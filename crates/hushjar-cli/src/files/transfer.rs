//! `huja export` and `huja import`, in the app's order of steps: an export
//! checks the master password first; an import parses the file, then
//! uploads what it found.

use std::io::{Read, Write};

use hushjar_core::exchange::import::Format;
use hushjar_daemon::exchange::{self, ExportFormat, ExportScope, Target};
use hushjar_daemon::worker::{Command, Event};
use zeroize::Zeroizing;

use super::{Handoff, absolute, one_account, piped_stdin, stdin_password};
use crate::Error;
use crate::commands::{Ctx, SIGN_IN_AGAIN};
use crate::conn::SLOW;

/// The largest import file, as in the app.
const MAX_IMPORT_BYTES: u64 = 64 * 1024 * 1024;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The master password and, for a password-protected export, the file's
/// password: the first and second lines of standard input.
fn export_passwords(
    ctx: &Ctx,
    format: ExportFormat,
) -> Result<(Zeroizing<String>, Option<Zeroizing<String>>), Error> {
    let text = piped_stdin(ctx, "--password-stdin")?;
    let mut lines = text.lines();
    let master = Zeroizing::new(lines.next().unwrap_or_default().to_string());
    if master.is_empty() {
        return Err(Error::msg("no master password on standard input"));
    }
    if !format.needs_file_password() {
        return Ok((master, None));
    }
    let file = Zeroizing::new(lines.next().unwrap_or_default().to_string());
    if file.is_empty() {
        return Err(Error::msg(
            "protected-json needs the file's password on the second line of standard input",
        ));
    }
    Ok((master, Some(file)))
}

pub(super) fn export(
    ctx: &Ctx,
    out: &mut impl Write,
    format: ExportFormat,
    scope: Option<&str>,
    output: Option<&str>,
    password_stdin: bool,
) -> Result<(), Error> {
    if !password_stdin {
        return Err(Error::msg(
            "export needs your master password: pipe it in with --password-stdin",
        ));
    }
    let (conn, account) = one_account(ctx)?;
    let (master, file_password) = export_passwords(ctx, format)?;
    let scope = match scope {
        None | Some("personal") => ExportScope::Personal,
        Some(organization) => ExportScope::Organization(organization.to_string()),
    };
    let handoff = match output {
        Some("-") => Some(Handoff::new(ctx)?),
        _ => None,
    };
    let path = match (&handoff, output) {
        (Some(h), _) => h.file(),
        (None, Some(path)) => absolute(path)?,
        (None, None) => absolute(&format.file_name(now()))?,
    };
    // As the app: the master password first, since the file may hold the
    // whole vault readable by anyone. The daemon refuses an export from
    // huja without it.
    conn.command(&account, Command::VerifyPassword { password: master });
    conn.wait(
        &account,
        SLOW,
        "check the master password",
        |event| match event {
            Event::PasswordVerified => Some(Ok(())),
            Event::PasswordRejected => Some(Err(Error::msg("wrong master password"))),
            Event::Failed { message } => Some(Err(Error::msg(message))),
            _ => None,
        },
    )?;
    conn.command(
        &account,
        Command::Export {
            scope,
            format,
            password: file_password,
            path: path.clone(),
        },
    );
    conn.wait(&account, SLOW, "export", |event| match event {
        Event::Exported { .. } => Some(Ok(())),
        Event::TransferFailed { message } | Event::Failed { message } => {
            Some(Err(Error::msg(message)))
        }
        _ => None,
    })?;
    match handoff {
        Some(h) => h.pass_on(out),
        None => writeln!(out, "{}", path.display()).map_err(Error::from),
    }
}

/// The import file's contents, from a path or standard input (`-`).
fn read_import(ctx: &Ctx, file: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    if file == "-" {
        let text = piped_stdin(ctx, "import -")?;
        return Ok(Zeroizing::new(text.as_bytes().to_vec()));
    }
    let path = absolute(file)?;
    let opened = std::fs::File::open(&path)
        .map_err(|e| Error::msg(format!("cannot open {}: {e}", path.display())))?;
    let mut bytes = Zeroizing::new(Vec::new());
    opened
        .take(MAX_IMPORT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| Error::msg(format!("cannot read {}: {e}", path.display())))?;
    if bytes.len() as u64 > MAX_IMPORT_BYTES {
        return Err(Error::msg(format!(
            "{} is too large to import (the limit is 64 MB)",
            path.display()
        )));
    }
    Ok(bytes)
}

pub(super) fn import(
    ctx: &Ctx,
    out: &mut impl Write,
    file: &str,
    format: Option<Format>,
    target: &Target,
    password_stdin: bool,
) -> Result<(), Error> {
    let bytes = read_import(ctx, file)?;
    let password = password_stdin.then(|| stdin_password(ctx)).transpose()?;
    let (conn, account) = one_account(ctx)?;
    conn.command(
        &account,
        Command::ParseImport {
            bytes,
            format,
            password,
        },
    );
    let mut parsed = conn.wait(&account, SLOW, "read the file", |event| match event {
        Event::ImportParsed { parsed } => Some(Ok(parsed)),
        Event::ImportPasswordNeeded { wrong: false } => Some(Err(Error::msg(
            "the file is protected with a password; pipe it in with --password-stdin",
        ))),
        Event::ImportPasswordNeeded { wrong: true } => {
            Some(Err(Error::msg("that password does not open the file")))
        }
        Event::TransferFailed { message } | Event::Failed { message } => {
            Some(Err(Error::msg(message)))
        }
        _ => None,
    })?;
    if parsed.items.is_empty() {
        return Err(Error::msg(format!(
            "nothing to import: {}",
            exchange::preview_text(&parsed)
        )));
    }
    exchange::apply_target(&mut parsed, target);
    conn.command(&account, Command::Import { parsed });
    let summary = conn.wait(&account, SLOW, "import", |event| match event {
        Event::Imported { summary, .. } => Some(Ok(summary)),
        Event::TransferFailed { message } | Event::Failed { message } => {
            Some(Err(Error::msg(message)))
        }
        Event::NeedsSignIn { .. } => Some(Err(Error::msg(SIGN_IN_AGAIN))),
        _ => None,
    })?;
    writeln!(out, "{}", exchange::summary_text(&summary))?;
    Ok(())
}
