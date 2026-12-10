//! `huja sends` and `huja send add|edit|remove|link`, with the app's
//! defaults: a new Send is deleted after 7 days and never expires before.

use std::io::Write;

use hushjar_core::api::MAX_FILE_BYTES;
use hushjar_core::send::{SendEntry, SendKind};
use hushjar_core::vault::iso_in;
use hushjar_daemon::daemon::SendSummary;
use hushjar_daemon::worker::{Command, Event};
use zeroize::Zeroizing;

use super::{SendContent, SendOptions, absolute, one_account, piped_stdin, stdin_password};
use crate::Error;
use crate::commands::{Ctx, SIGN_IN_AGAIN, reading};
use crate::conn::{Conn, SLOW};
use crate::output::{account_name, cell};

/// The largest message the daemon's socket carries is 256 MB of JSON, in
/// which each byte of a file takes up to four characters.
const MAX_FRAME_FILE: usize = 60 << 20;

fn kind_name(kind: SendKind) -> &'static str {
    match kind {
        SendKind::Text => "text",
        SendKind::File => "file",
        SendKind::Other(_) => "other",
    }
}

/// `ID TYPE NAME VIEWS DELETION EXPIRATION FLAGS ACCOUNT`, tab-separated.
fn write_row(out: &mut impl Write, conn: &Conn, send: &SendSummary) -> Result<(), Error> {
    let views = match send.max_access_count {
        Some(max) => format!("{}/{max}", send.access_count),
        None => send.access_count.to_string(),
    };
    let mut flags = Vec::new();
    if send.disabled {
        flags.push("disabled");
    }
    if send.has_password {
        flags.push("password");
    }
    if send.hide_email {
        flags.push("hide-email");
    }
    writeln!(
        out,
        "{}\t{}\t{}\t{views}\t{}\t{}\t{}\t{}",
        send.id,
        kind_name(send.kind),
        cell(&send.name),
        send.deletion_date,
        send.expiration_date.as_deref().unwrap_or("never"),
        if flags.is_empty() {
            "-".to_string()
        } else {
            flags.join(",")
        },
        account_name(&conn.accounts, &send.account),
    )?;
    Ok(())
}

pub(super) fn list(ctx: &Ctx, out: &mut impl Write) -> Result<(), Error> {
    let (conn, open) = reading(ctx)?;
    let mut sends = conn.sends()?;
    sends.retain(|s| open.contains(&s.account));
    sends.sort_by(|a, b| (a.name.to_lowercase(), &a.id).cmp(&(b.name.to_lowercase(), &b.id)));
    for send in &sends {
        write_row(out, &conn, send)?;
    }
    Ok(())
}

/// The Send with this ID, or else the one with this name.
fn find(ctx: &Ctx, wanted: &str) -> Result<(Conn, SendSummary), Error> {
    let (conn, open) = reading(ctx)?;
    let mut sends = conn.sends()?;
    sends.retain(|s| open.contains(&s.account));
    if let Some(i) = sends.iter().position(|s| s.id == wanted) {
        let found = sends.swap_remove(i);
        return Ok((conn, found));
    }
    let mut named: Vec<SendSummary> = sends.into_iter().filter(|s| s.name == wanted).collect();
    match named.len() {
        0 => Err(Error::msg(format!("no Send found for '{wanted}'"))),
        1 => Ok((conn, named.remove(0))),
        _ => {
            let mut message =
                format!("several Sends are named '{wanted}'; pick one by ID (or --account):");
            for s in &named {
                message.push_str(&format!(
                    "\n  {}\t{}\t{}",
                    s.id,
                    cell(&s.name),
                    account_name(&conn.accounts, &s.account)
                ));
            }
            Err(Error::msg(message))
        }
    }
}

/// Puts the options into `send`, as the app's form does.
fn apply(send: &mut SendEntry, options: &SendOptions) -> Result<(), Error> {
    if let Some(name) = &options.name {
        if name.trim().is_empty() {
            return Err(Error::msg("give the Send a name"));
        }
        send.name = name.trim().to_string();
    }
    if let Some(notes) = &options.notes {
        send.notes = notes.clone();
    }
    if let Some(hide) = options.hide_text {
        if send.kind != SendKind::Text {
            return Err(Error::msg("--hide-text and --show-text are for text Sends"));
        }
        send.hide_text = hide;
    }
    if let Some(max) = options.max_access {
        send.max_access_count = max;
    }
    if let Some(expires) = options.expires {
        send.expiration_date = expires.map(iso_in);
    }
    if let Some(seconds) = options.delete_after {
        send.deletion_date = iso_in(seconds);
    }
    if let Some(hide) = options.hide_email {
        send.hide_email = hide;
    }
    if let Some(disabled) = options.disabled {
        send.disabled = disabled;
    }
    Ok(())
}

/// Text from standard input, without the line break that ends it.
fn stdin_text(ctx: &Ctx) -> Result<String, Error> {
    let text = piped_stdin(ctx, "--text-stdin")?;
    let text = text
        .strip_suffix('\n')
        .map(|t| t.strip_suffix('\r').unwrap_or(t))
        .unwrap_or(&text);
    if text.is_empty() {
        return Err(Error::msg("no text on standard input"));
    }
    Ok(text.to_string())
}

/// Saves the Send and returns its share link.
fn save(conn: &Conn, account: &str, command: Command) -> Result<Zeroizing<String>, Error> {
    conn.command(account, command);
    conn.wait(account, SLOW, "save the Send", |event| match event {
        Event::SendSaved { link, .. } => {
            Some(link.ok_or_else(|| Error::msg("the Send was saved, but its link cannot be made")))
        }
        Event::Failed { message } | Event::SaveUncertain { message } => {
            Some(Err(Error::msg(message)))
        }
        Event::NeedsSignIn { .. } => Some(Err(Error::msg(format!("{SIGN_IN_AGAIN} to save")))),
        _ => None,
    })
}

/// The file of a new file Send: its name and contents.
fn read_file(file: &str) -> Result<(String, Zeroizing<Vec<u8>>), Error> {
    let path = absolute(file)?;
    let length = std::fs::metadata(&path)
        .map_err(|e| Error::msg(format!("cannot read {}: {e}", path.display())))?
        .len();
    if length > MAX_FILE_BYTES as u64 {
        return Err(Error::msg(format!(
            "{} is too large; the limit is {} MB",
            path.display(),
            MAX_FILE_BYTES >> 20
        )));
    }
    if length > MAX_FRAME_FILE as u64 {
        return Err(Error::msg(format!(
            "{} is too large for huja to hand to the Hushjar daemon (the limit is {} MB); \
             share it from the Hushjar app",
            path.display(),
            MAX_FRAME_FILE >> 20
        )));
    }
    let bytes = std::fs::read(&path)
        .map_err(|e| Error::msg(format!("cannot read {}: {e}", path.display())))?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| Error::msg(format!("{} has no file name", path.display())))?;
    Ok((name, Zeroizing::new(bytes)))
}

pub(super) fn add(
    ctx: &Ctx,
    out: &mut impl Write,
    content: &SendContent,
    options: &SendOptions,
) -> Result<(), Error> {
    let file = match content {
        SendContent::File(path) => Some(read_file(path)?),
        SendContent::Text => None,
    };
    let (conn, account) = one_account(ctx)?;
    let mut send = SendEntry::new(match content {
        SendContent::Text => SendKind::Text,
        SendContent::File(_) => SendKind::File,
    });
    if let Some((name, _)) = &file {
        send.name = name.clone();
    }
    apply(&mut send, options)?;
    let password = options
        .password_stdin
        .then(|| stdin_password(ctx))
        .transpose()?;
    let command = match file {
        Some((file_name, bytes)) => Command::CreateFileSend {
            send: Box::new(send),
            file_name,
            bytes,
            password,
        },
        None => {
            send.text = stdin_text(ctx)?;
            Command::SaveSend {
                send: Box::new(send),
                password,
                remove_password: false,
            }
        }
    };
    let link = save(&conn, &account, command)?;
    writeln!(out, "{}", link.as_str())?;
    Ok(())
}

pub(super) fn edit(
    ctx: &Ctx,
    out: &mut impl Write,
    wanted: &str,
    options: &SendOptions,
) -> Result<(), Error> {
    let (conn, found) = find(ctx, wanted)?;
    let mut send = conn.get_send(&found.account, &found.id)?;
    if let SendKind::Other(_) = send.kind {
        return Err(Error::msg(
            "this kind of Send can only be changed in another app",
        ));
    }
    apply(&mut send, options)?;
    if options.text_stdin {
        if send.kind != SendKind::Text {
            return Err(Error::msg("--text-stdin is for text Sends"));
        }
        send.text = stdin_text(ctx)?;
    }
    let password = options
        .password_stdin
        .then(|| stdin_password(ctx))
        .transpose()?;
    let link = save(
        &conn,
        &found.account,
        Command::SaveSend {
            send,
            password,
            remove_password: options.remove_password,
        },
    )?;
    writeln!(out, "{}", link.as_str())?;
    Ok(())
}

pub(super) fn remove(ctx: &Ctx, wanted: &str) -> Result<(), Error> {
    let (conn, found) = find(ctx, wanted)?;
    let account = &found.account;
    conn.command(account, Command::DeleteSend(found.id.clone()));
    conn.wait(account, SLOW, "delete the Send", |event| match event {
        Event::Changed { .. } => Some(Ok(())),
        Event::Failed { message } => Some(Err(Error::msg(message))),
        Event::NeedsSignIn { .. } => Some(Err(Error::msg(SIGN_IN_AGAIN))),
        _ => None,
    })
}

pub(super) fn link(ctx: &Ctx, out: &mut impl Write, wanted: &str) -> Result<(), Error> {
    let (conn, found) = find(ctx, wanted)?;
    let send = conn.get_send(&found.account, &found.id)?;
    let key = send
        .key
        .as_ref()
        .ok_or_else(|| Error::msg("the Send's key cannot be read"))?;
    let profile = conn
        .accounts
        .iter()
        .find(|a| a.profile.id == found.account)
        .map(|a| &a.profile)
        .ok_or_else(|| Error::msg("the Send's account is gone"))?;
    let link = Zeroizing::new(profile.server.send_link(&send.access_id, key.material()));
    writeln!(out, "{}", link.as_str())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_change_only_what_they_name() {
        let mut send = SendEntry::new(SendKind::Text);
        let deletion = send.deletion_date.clone();
        apply(
            &mut send,
            &SendOptions {
                name: Some("  Note ".into()),
                max_access: Some(Some(2)),
                expires: Some(Some(3_600)),
                hide_email: Some(true),
                ..SendOptions::default()
            },
        )
        .unwrap();
        assert_eq!(send.name, "Note");
        assert_eq!(send.max_access_count, Some(2));
        assert!(send.expiration_date.is_some());
        assert!(send.hide_email && !send.disabled);
        assert_eq!(send.deletion_date, deletion);
        apply(
            &mut send,
            &SendOptions {
                expires: Some(None),
                max_access: Some(None),
                ..SendOptions::default()
            },
        )
        .unwrap();
        assert_eq!(send.expiration_date, None);
        assert_eq!(send.max_access_count, None);
        let mut file = SendEntry::new(SendKind::File);
        assert!(
            apply(
                &mut file,
                &SendOptions {
                    hide_text: Some(true),
                    ..SendOptions::default()
                }
            )
            .is_err()
        );
        assert!(
            apply(
                &mut file,
                &SendOptions {
                    name: Some(" ".into()),
                    ..SendOptions::default()
                }
            )
            .is_err()
        );
    }
}
