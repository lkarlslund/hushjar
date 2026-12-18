//! The commands. Each takes the context and a writer for its output, so
//! they run without a terminal in tests.

use std::io::Write;
use std::path::{Path, PathBuf};

use hushjar_core::generator::{self, PassphraseOptions, PasswordOptions};
use hushjar_daemon::daemon::{AccountInfo, ItemSummary};
use hushjar_daemon::worker::{Command, Event};
use zeroize::Zeroizing;

use crate::Error;
use crate::args::{Cmd, Generate, Needle, USAGE};
use crate::conn::{self, Conn, SLOW};
use crate::{items, matching, organize, output, settings};

/// `huja usage`: the guide for scripts and agents, as built.
const GUIDE: &str = include_str!("../../../docs/cli.md");

pub const LOCKED: &str = "Hushjar is locked; run huja unlock";
pub(crate) const SIGN_IN_AGAIN: &str = "sign in again: run huja login";

/// Asks for a password without echo; the text is the prompt.
pub type Prompt = fn(&str) -> std::io::Result<Zeroizing<String>>;
/// Reads standard input to its end.
pub type Stdin = fn() -> std::io::Result<Zeroizing<String>>;

/// What the commands need from their surroundings.
pub struct Ctx {
    /// The data folder and the daemon's socket, or why they are unknown.
    pub location: Result<(PathBuf, PathBuf), String>,
    /// `--account`.
    pub account: Option<String>,
    /// Whether standard input is a terminal (`--password-stdin` needs it
    /// piped).
    pub interactive: bool,
    pub prompt: Prompt,
    pub stdin: Stdin,
}

impl Ctx {
    pub(crate) fn socket(&self) -> Result<&Path, Error> {
        self.location
            .as_ref()
            .map(|(_, socket)| socket.as_path())
            .map_err(|e| Error::msg(e.clone()))
    }

    pub(crate) fn root(&self) -> Result<&Path, Error> {
        self.location
            .as_ref()
            .map(|(root, _)| root.as_path())
            .map_err(|e| Error::msg(e.clone()))
    }
}

/// Reads standard input to its end.
pub fn read_stdin() -> std::io::Result<Zeroizing<String>> {
    use std::io::Read;
    let mut text = Zeroizing::new(String::new());
    std::io::stdin().read_to_string(&mut text)?;
    Ok(text)
}

/// A new password, as `huja generate` makes it.
pub(crate) fn make_password(options: &Generate) -> Result<Zeroizing<String>, Error> {
    if options.diceware {
        generator::passphrase(&PassphraseOptions {
            num_words: options.len.unwrap_or(5),
            ..PassphraseOptions::default()
        })
    } else {
        let letters = !options.only_numbers;
        let special = !options.no_symbols && !options.only_numbers;
        generator::password(&PasswordOptions {
            length: options.len.unwrap_or(16),
            lowercase: letters,
            uppercase: letters,
            numbers: true,
            special,
            min_lowercase: u8::from(letters),
            min_uppercase: u8::from(letters),
            min_number: 1,
            min_special: u8::from(special),
            avoid_ambiguous: options.nonconfusables,
        })
    }
    .map_err(|e| Error::msg(e.to_string()))
}

/// Asks for a password on the terminal.
pub fn ask_password(prompt: &str) -> std::io::Result<Zeroizing<String>> {
    rpassword::prompt_password(prompt).map(Zeroizing::new)
}

pub fn run(ctx: &Ctx, cmd: &Cmd, out: &mut impl Write) -> Result<(), Error> {
    match cmd {
        Cmd::Help => out.write_all(USAGE.as_bytes()).map_err(Error::from),
        Cmd::Usage => out.write_all(GUIDE.as_bytes()).map_err(Error::from),
        Cmd::Version => writeln!(out, "huja {}", hushjar_core::VERSION).map_err(Error::from),
        Cmd::Daemon => conn::run_daemon(),
        Cmd::Status => status(ctx, out),
        Cmd::Unlocked => unlocked(ctx),
        Cmd::Unlock => unlock(ctx),
        Cmd::Lock => lock(ctx),
        Cmd::Sync => sync(ctx),
        Cmd::StopAgent => stop(ctx),
        Cmd::Configure => crate::configure::run(ctx),
        Cmd::SshAgent { shell } => crate::ssh_agent::run(ctx, *shell, out),
        Cmd::List { fields, archived } => {
            let (conn, open) = reading(ctx)?;
            let listing = conn.listing()?;
            let items: Vec<&ItemSummary> = listing
                .items
                .iter()
                .filter(|i| open.contains(&i.account) && !i.deleted && i.archived == *archived)
                .collect();
            output::write_list(out, &items, fields, &conn.accounts, &listing.organizations)
        }
        Cmd::Search {
            term,
            fields,
            folder,
            archived,
        } => {
            let (conn, open) = reading(ctx)?;
            let listing = conn.listing()?;
            let items: Vec<ItemSummary> = listing
                .items
                .iter()
                .filter(|i| open.contains(&i.account) && !i.deleted && i.archived == *archived)
                .cloned()
                .collect();
            let found = matching::search(&items, term, folder.as_deref());
            output::write_list(out, &found, fields, &conn.accounts, &listing.organizations)
        }
        Cmd::Get {
            needle,
            field,
            full,
            raw,
        } => get(ctx, needle, field.as_deref(), *full, *raw, out),
        Cmd::Code { needle } => {
            let (conn, found) = pick(ctx, needle)?;
            let item = conn.get(&found.account, &found.id)?;
            let code = output::totp_code(&item)?;
            writeln!(out, "{}", code.as_str())?;
            Ok(())
        }
        Cmd::History { needle } => {
            let (conn, found) = pick(ctx, needle)?;
            let item = conn.get(&found.account, &found.id)?;
            if output::password_hidden(&item) {
                return Err(Error::msg(output::HIDDEN));
            }
            for entry in &item.password_history {
                writeln!(out, "{}: {}", entry.last_used, entry.password)?;
            }
            Ok(())
        }
        Cmd::Generate(options) => {
            let password = make_password(options)?;
            writeln!(out, "{}", password.as_str())?;
            Ok(())
        }
        Cmd::Add { kind, values } => items::add(ctx, out, *kind, values),
        Cmd::Edit { needle, values } => items::edit(ctx, out, needle, values),
        Cmd::Clone {
            needle,
            name,
            to_folder,
        } => items::clone_item(ctx, out, needle, name.as_deref(), to_folder.as_deref()),
        Cmd::Remove { needle } => remove(ctx, needle),
        Cmd::Trash { fields } => organize::trash(ctx, out, fields),
        Cmd::Restore { needle } => organize::restore(ctx, needle),
        Cmd::Purge { needle, yes } => organize::purge(ctx, needle, *yes),
        Cmd::Archive { needle } => organize::archive(ctx, needle, true),
        Cmd::Unarchive { needle } => organize::archive(ctx, needle, false),
        Cmd::Move {
            needle,
            to_folder,
            organization,
            collections,
        } => organize::move_to(
            ctx,
            needle,
            to_folder.as_deref(),
            organization.as_deref(),
            collections,
        ),
        Cmd::Collections {
            needle,
            organization,
            collections,
        } => organize::collections(
            ctx,
            out,
            needle.as_ref(),
            organization.as_deref(),
            collections,
        ),
        Cmd::Organizations => organize::organizations(ctx, out),
        Cmd::Folders => organize::folders(ctx, out),
        Cmd::Folder(folder) => organize::folder(ctx, folder),
        Cmd::Settings(command) => settings::run(ctx, out, command),
        Cmd::Files(cmd) => crate::files::run(ctx, cmd, out),
        Cmd::Account(cmd) => crate::accounts::run(ctx, cmd, out),
    }
}

/// The accounts `--account` names (by email, local ID or server name), or
/// all of them.
pub(crate) fn select(
    accounts: &[AccountInfo],
    spec: Option<&str>,
) -> Result<Vec<AccountInfo>, Error> {
    let Some(spec) = spec else {
        return Ok(accounts.to_vec());
    };
    let chosen: Vec<AccountInfo> = accounts
        .iter()
        .filter(|a| {
            a.profile.id == spec
                || a.profile.email.eq_ignore_ascii_case(spec)
                || a.profile.server.name.eq_ignore_ascii_case(spec)
        })
        .cloned()
        .collect();
    if chosen.is_empty() {
        return Err(Error::msg(format!("no account matches '{spec}'")));
    }
    Ok(chosen)
}

pub(crate) fn describe(account: &AccountInfo) -> String {
    format!(
        "{} ({})",
        account.profile.email, account.profile.server.name
    )
}

fn status(ctx: &Ctx, out: &mut impl Write) -> Result<(), Error> {
    let accounts = match Conn::open(ctx.socket()?) {
        Ok(conn) => conn.accounts,
        // No daemon: every account is locked.
        Err(_) => {
            let root = ctx.root()?;
            if !root.is_dir() {
                return Ok(());
            }
            conn::open_store(root.to_path_buf())
                .map_err(|e| Error::msg(format!("cannot open the data folder: {e}")))?
                .profiles()
                .into_iter()
                .map(|profile| AccountInfo {
                    profile,
                    unlocked: false,
                    asks: false,
                })
                .collect()
        }
    };
    for account in select(&accounts, ctx.account.as_deref())? {
        writeln!(
            out,
            "{}\t{}\t{}",
            account.profile.email,
            account.profile.server.name,
            if account.unlocked {
                "unlocked"
            } else {
                "locked"
            }
        )?;
    }
    Ok(())
}

fn unlocked(ctx: &Ctx) -> Result<(), Error> {
    let conn = Conn::open(ctx.socket()?).map_err(|_| Error::Quiet)?;
    let chosen = select(&conn.accounts, ctx.account.as_deref()).map_err(|_| Error::Quiet)?;
    if chosen.iter().any(|a| a.unlocked) {
        Ok(())
    } else {
        Err(Error::Quiet)
    }
}

/// Asks for each account's master password and unlocks it, three tries
/// each. An account the app has unlocked, and asks about, is vouched for
/// instead: once its password is typed here, huja may use it without
/// asking.
fn unlock_accounts(ctx: &Ctx, conn: &Conn, accounts: &[AccountInfo]) -> Result<(), Error> {
    for account in accounts.iter().filter(|a| !a.unlocked || a.asks) {
        let vouch = account.unlocked;
        let prompt = if vouch {
            format!(
                "Master password for {} (so huja needn't ask Hushjar's window): ",
                describe(account)
            )
        } else {
            format!("Master password for {}: ", describe(account))
        };
        let mut last = String::new();
        let mut done = false;
        for _ in 0..3 {
            let password = (ctx.prompt)(&prompt).map_err(|e| {
                Error::msg(format!(
                    "cannot ask for the master password without a terminal ({e})"
                ))
            })?;
            if password.is_empty() {
                return Err(Error::msg("no password given"));
            }
            match try_password(conn, account, password)? {
                Tried::Unlocked => {
                    done = true;
                    break;
                }
                Tried::Refused(message) => last = message,
                Tried::NeedsSignIn {
                    challenge,
                    password,
                } => {
                    // A logged-out account: go on signing in on the terminal.
                    crate::accounts::sign_in_again(ctx, conn, account, challenge, password)?;
                    done = true;
                    break;
                }
            }
            eprintln!("huja: {last}");
        }
        if !done {
            return Err(Error::msg(format!(
                "could not unlock {}: {last}",
                account.profile.email
            )));
        }
    }
    Ok(())
}

/// How a master password did.
pub(crate) enum Tried {
    Unlocked,
    /// Wrong, or failed for this reason.
    Refused(String),
    /// A logged-out account signed in online and needs a two-step login
    /// (`challenge`) or a new-device code (`None`).
    NeedsSignIn {
        challenge: Option<Box<hushjar_core::api::TwoFactorChallenge>>,
        password: Zeroizing<String>,
    },
}

/// Unlocks an account with its master password, or, for an account the
/// app unlocked and asks about, vouches for it.
pub(crate) fn try_password(
    conn: &Conn,
    account: &AccountInfo,
    password: Zeroizing<String>,
) -> Result<Tried, Error> {
    let id = &account.profile.id;
    conn.command(
        id,
        if account.unlocked {
            Command::VerifyPassword { password }
        } else {
            Command::Unlock { password }
        },
    );
    conn.wait(id, SLOW, "unlock", |event| match event {
        Event::Unlocked { .. } | Event::PasswordVerified => Some(Ok(Tried::Unlocked)),
        Event::PasswordRejected => Some(Ok(Tried::Refused("wrong master password".into()))),
        Event::Failed { message } => Some(Ok(Tried::Refused(message))),
        Event::UnlockNeedsSignIn {
            challenge,
            password,
        } => Some(Ok(Tried::NeedsSignIn {
            challenge,
            password,
        })),
        _ => None,
    })
}

fn unlock(ctx: &Ctx) -> Result<(), Error> {
    let conn = Conn::open_or_start(ctx.socket()?)?;
    if conn.accounts.is_empty() {
        return Err(Error::msg(
            "no accounts; add one with huja login or in the Hushjar app",
        ));
    }
    let chosen = select(&conn.accounts, ctx.account.as_deref())?;
    unlock_accounts(ctx, &conn, &chosen)
}

/// A connection for a command that reads the vault, and the local IDs of
/// the chosen accounts that are unlocked. Never asks for a password: with
/// everything locked it fails, and the user runs `huja unlock`.
pub(crate) fn reading(ctx: &Ctx) -> Result<(Conn, Vec<String>), Error> {
    let conn = Conn::open_or_start(ctx.socket()?)?;
    let ids: Vec<String> = select(&conn.accounts, ctx.account.as_deref())?
        .iter()
        .filter(|a| a.unlocked)
        .map(|a| a.profile.id.clone())
        .collect();
    if ids.is_empty() {
        return Err(Error::msg(LOCKED));
    }
    Ok((conn, ids))
}

/// The one item `needle` means, outside the trash.
pub(crate) fn pick(ctx: &Ctx, needle: &Needle) -> Result<(Conn, ItemSummary), Error> {
    pick_where(ctx, needle, |i| !i.deleted)
}

/// The one item `needle` means among those `keep` keeps.
pub(crate) fn pick_where(
    ctx: &Ctx,
    needle: &Needle,
    keep: impl Fn(&ItemSummary) -> bool,
) -> Result<(Conn, ItemSummary), Error> {
    let (conn, open) = reading(ctx)?;
    let listing = conn.listing()?;
    let mut aliases = listing.aliases;
    aliases.retain(|a| open.contains(&a.account));
    let needle = &matching::current_id(&aliases, needle);
    let mut items = listing.items;
    items.retain(|i| open.contains(&i.account) && keep(i));
    let found = matching::find(&items, needle);
    match found.as_slice() {
        [] => Err(Error::msg(format!("no item found for '{}'", needle.needle))),
        [one] => {
            let one = (*one).clone();
            Ok((conn, one))
        }
        many => {
            let mut message =
                String::from("several items match; narrow it with USER, --folder or --account:");
            for item in many {
                message.push_str(&format!(
                    "\n  {}\t{}\t{}\t{}",
                    item.name,
                    item.user,
                    item.folder,
                    output::account_name(&conn.accounts, &item.account)
                ));
            }
            Err(Error::msg(message))
        }
    }
}

fn get(
    ctx: &Ctx,
    needle: &Needle,
    field: Option<&str>,
    full: bool,
    raw: bool,
    out: &mut impl Write,
) -> Result<(), Error> {
    if u8::from(field.is_some()) + u8::from(full) + u8::from(raw) > 1 {
        return Err(Error::msg("choose one of --field, --full and --raw"));
    }
    let (conn, found) = pick(ctx, needle)?;
    let item = conn.get(&found.account, &found.id)?;
    if raw {
        let account = output::account_name(&conn.accounts, &found.account);
        let value = output::raw_json(&item, &found.folder, account);
        let text = Zeroizing::new(
            serde_json::to_string_pretty(&value).map_err(|e| Error::msg(e.to_string()))?,
        );
        writeln!(out, "{}", text.as_str())?;
        return Ok(());
    }
    output::write_item(out, &item, field, full)
}

fn remove(ctx: &Ctx, needle: &Needle) -> Result<(), Error> {
    let (conn, found) = pick(ctx, needle)?;
    let account = &found.account;
    conn.command(account, Command::Trash(found.id.clone()));
    conn.wait(
        account,
        SLOW,
        "move the item to the trash",
        |event| match event {
            Event::Changed { .. } => Some(Ok(())),
            Event::Failed { message } | Event::ItemActionFailed { message } => {
                Some(Err(Error::msg(message)))
            }
            Event::NeedsSignIn { .. } => Some(Err(Error::msg(SIGN_IN_AGAIN))),
            _ => None,
        },
    )
}

fn lock(ctx: &Ctx) -> Result<(), Error> {
    // Without a daemon everything is locked already.
    let Ok(conn) = Conn::open(ctx.socket()?) else {
        return Ok(());
    };
    for account in select(&conn.accounts, ctx.account.as_deref())? {
        if !account.unlocked {
            continue;
        }
        let id = &account.profile.id;
        conn.command(id, Command::Lock);
        conn.wait(id, SLOW, "lock", |event| {
            matches!(event, Event::Locked).then_some(Ok(()))
        })?;
    }
    Ok(())
}

fn sync(ctx: &Ctx) -> Result<(), Error> {
    let conn = Conn::open_or_start(ctx.socket()?)?;
    let chosen = select(&conn.accounts, ctx.account.as_deref())?;
    if !chosen.iter().any(|a| a.unlocked) {
        return Err(Error::msg(LOCKED));
    }
    let mut failed = false;
    for account in &chosen {
        let email = &account.profile.email;
        if !account.unlocked {
            // Named on purpose: say so. Otherwise locked accounts wait.
            if ctx.account.is_some() {
                eprintln!("huja: {email} is locked; run huja unlock");
                failed = true;
            }
            continue;
        }
        let id = &account.profile.id;
        conn.command(id, Command::Sync);
        let result = conn.wait(id, SLOW, "sync", |event| match event {
            Event::Synced { .. } => Some(Ok(())),
            Event::Failed { message } => Some(Err(Error::msg(message))),
            Event::NeedsSignIn { .. } => Some(Err(Error::msg(SIGN_IN_AGAIN))),
            _ => None,
        });
        if let Err(Error::Msg(message)) = result {
            eprintln!("huja: {email}: {message}");
            failed = true;
        }
    }
    if failed { Err(Error::Quiet) } else { Ok(()) }
}

fn stop(ctx: &Ctx) -> Result<(), Error> {
    crate::conn::stop_any(ctx.socket()?);
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use hushjar_daemon::daemon::Daemon;
    use hushjar_daemon::transport;

    fn no_prompt(_: &str) -> std::io::Result<Zeroizing<String>> {
        Err(std::io::ErrorKind::Unsupported.into())
    }

    fn no_stdin() -> std::io::Result<Zeroizing<String>> {
        Ok(Zeroizing::new(String::new()))
    }

    #[test]
    fn status_and_list_against_a_daemon_with_no_accounts() {
        let dir = std::env::temp_dir().join(format!("huja-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let root = dir.join("data");
        let socket = dir.join("run").join("daemon.sock");
        let store = conn::open_store(root.clone()).unwrap();
        let daemon = Daemon::start(store);
        let listener = transport::listen(&daemon, &socket).unwrap();
        let ctx = Ctx {
            location: Ok((root, socket.clone())),
            account: None,
            interactive: false,
            prompt: no_prompt,
            stdin: no_stdin,
        };
        let mut out = Vec::new();
        run(&ctx, &Cmd::Status, &mut out).unwrap();
        assert!(out.is_empty());
        let list = Cmd::List {
            fields: vec![crate::args::Field::Name],
            archived: false,
        };
        assert_eq!(run(&ctx, &list, &mut out), Err(Error::msg(LOCKED)));
        assert!(out.is_empty());
        assert_eq!(run(&ctx, &Cmd::Unlocked, &mut out), Err(Error::Quiet));
        let other = Ctx {
            account: Some("nobody@example.invalid".into()),
            ..ctx
        };
        assert!(run(&other, &Cmd::Status, &mut out).is_err());
        // stop-agent stops the daemon.
        run(&other, &Cmd::StopAgent, &mut out).unwrap();
        daemon.wait();
        drop(listener);
        assert!(!socket.exists());
        // With no daemon, status reads the accounts from the data folder.
        run(
            &Ctx {
                account: None,
                ..other
            },
            &Cmd::Status,
            &mut out,
        )
        .unwrap();
        assert!(out.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
