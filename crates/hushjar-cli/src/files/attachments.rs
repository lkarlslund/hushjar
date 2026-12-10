//! `huja attachments` and `huja attachment get|add|remove`.

use std::io::Write;

use hushjar_core::vault::{Attachment, Item};
use hushjar_daemon::worker::{Command, Event};

use super::{Handoff, absolute};
use crate::Error;
use crate::args::Needle;
use crate::commands::{Ctx, SIGN_IN_AGAIN, pick};
use crate::conn::{Conn, SLOW};
use crate::output::cell;

/// Lists the item's attachments: `ID<TAB>NAME<TAB>SIZE`.
pub(super) fn list(ctx: &Ctx, needle: &Needle, out: &mut impl Write) -> Result<(), Error> {
    let (conn, found) = pick(ctx, needle)?;
    let item = conn.get(&found.account, &found.id)?;
    for a in &item.attachments {
        writeln!(out, "{}\t{}\t{}", a.id, cell(&a.file_name), a.size)?;
    }
    Ok(())
}

/// The attachment with this ID, or else the one with this name.
fn find<'a>(item: &'a Item, wanted: &str) -> Result<&'a Attachment, Error> {
    if let Some(a) = item.attachments.iter().find(|a| a.id == wanted) {
        return Ok(a);
    }
    let named: Vec<&Attachment> = item
        .attachments
        .iter()
        .filter(|a| a.file_name == wanted)
        .collect();
    match named.as_slice() {
        [] => Err(Error::msg(format!(
            "{} has no attachment '{wanted}'",
            item.name
        ))),
        [one] => Ok(one),
        many => {
            let mut message = format!("several attachments are named '{wanted}'; pick one by ID:");
            for a in many {
                message.push_str(&format!("\n  {}\t{}\t{}", a.id, cell(&a.file_name), a.size));
            }
            Err(Error::msg(message))
        }
    }
}

/// Writes the attachment to `output`, or to standard output for `None` and
/// `-`.
pub(super) fn get(
    ctx: &Ctx,
    needle: &Needle,
    wanted: &str,
    output: Option<&str>,
    out: &mut impl Write,
) -> Result<(), Error> {
    let (conn, found) = pick(ctx, needle)?;
    let item = conn.get(&found.account, &found.id)?;
    let attachment = find(&item, wanted)?;
    let handoff = match output {
        None | Some("-") => Some(Handoff::new(ctx)?),
        Some(_) => None,
    };
    let path = match (&handoff, output) {
        (Some(h), _) => h.file(),
        (None, Some(path)) => absolute(path)?,
        (None, None) => unreachable!("no output is standard output"),
    };
    let account = &found.account;
    conn.command(
        account,
        Command::DownloadAttachment {
            item: item.id.clone(),
            attachment: attachment.id.clone(),
            path,
            open: false,
        },
    );
    conn.wait(
        account,
        SLOW,
        "download the attachment",
        |event| match event {
            Event::AttachmentWritten { .. } => Some(Ok(())),
            other => failure(other),
        },
    )?;
    match handoff {
        Some(h) => h.pass_on(out),
        None => Ok(()),
    }
}

/// An item action's failure; `None` for events to pass over.
fn failure(event: Event) -> Option<Result<(), Error>> {
    match event {
        // Explained by the `NeedsSignIn` before it.
        Event::ItemActionFailed { message } if message.is_empty() => {
            Some(Err(Error::msg(SIGN_IN_AGAIN)))
        }
        Event::ItemActionFailed { message } | Event::Failed { message } => {
            Some(Err(Error::msg(message)))
        }
        _ => None,
    }
}

/// Runs an attachment change and waits for it.
fn change(conn: &Conn, account: &str, command: Command, what: &str) -> Result<(), Error> {
    conn.command(account, command);
    conn.wait(account, SLOW, what, |event| match event {
        Event::ItemActionDone { .. } => Some(Ok(())),
        other => failure(other),
    })
}

fn changeable(item: &Item) -> Result<(), Error> {
    if item.editable {
        Ok(())
    } else {
        Err(Error::msg(format!("{} cannot be changed", item.name)))
    }
}

pub(super) fn add(ctx: &Ctx, needle: &Needle, file: &str) -> Result<(), Error> {
    let path = absolute(file)?;
    if !path.is_file() {
        return Err(Error::msg(format!("no file at {}", path.display())));
    }
    let (conn, found) = pick(ctx, needle)?;
    let item = conn.get(&found.account, &found.id)?;
    changeable(&item)?;
    change(
        &conn,
        &found.account,
        Command::AddAttachment {
            item: item.id.clone(),
            path,
        },
        "attach the file",
    )
}

pub(super) fn remove(ctx: &Ctx, needle: &Needle, wanted: &str) -> Result<(), Error> {
    let (conn, found) = pick(ctx, needle)?;
    let item = conn.get(&found.account, &found.id)?;
    changeable(&item)?;
    let attachment = find(&item, wanted)?;
    change(
        &conn,
        &found.account,
        Command::DeleteAttachment {
            item: item.id.clone(),
            attachment: attachment.id.clone(),
        },
        "delete the attachment",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use hushjar_core::vault::ItemKind;

    #[test]
    fn attachments_are_found_by_id_then_name() {
        let mut item = Item::new(ItemKind::Login, None, None);
        item.name = "Mail".into();
        let file = |id: &str, name: &str| Attachment {
            id: id.into(),
            file_name: name.into(),
            size: 10,
            size_name: "10 Bytes".into(),
        };
        item.attachments = vec![
            file("a1", "x.txt"),
            file("a2", "y.txt"),
            file("a3", "y.txt"),
        ];
        assert_eq!(find(&item, "a2").unwrap().id, "a2");
        assert_eq!(find(&item, "x.txt").unwrap().id, "a1");
        let Err(Error::Msg(many)) = find(&item, "y.txt") else {
            panic!("expected several");
        };
        assert!(many.contains("a2\ty.txt\t10") && many.contains("a3"));
        assert!(find(&item, "z.txt").is_err());
    }
}
