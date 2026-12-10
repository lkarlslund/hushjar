//! `huja settings`: the settings the background service reads, shown as
//! `key<TAB>value` and changed through the daemon, which asks the app
//! before a change that loosens the protection.

use std::io::Write;

use hushjar_core::vault::ItemKind;
use hushjar_daemon::daemon::Request;
use hushjar_daemon::settings::{Current, Setting};
use hushjar_daemon::ssh::{self, AskMode};

use crate::Error;
use crate::args::{Needle, SettingsCmd};
use crate::commands::{Ctx, pick};
use crate::conn::{self, Conn};

/// The `lock-after` values, in the order of
/// [`hushjar_daemon::settings::LOCK_AFTER_SECONDS`].
const LOCK_AFTER: [&str; 7] = ["1m", "5m", "15m", "30m", "1h", "4h", "never"];

/// The prefix of a key's own setting: `ssh-key.ITEM`.
const SSH_KEY: &str = "ssh-key.";

fn mode_name(mode: AskMode) -> &'static str {
    match mode {
        AskMode::Always => "never",
        AskMode::FirstTime => "first",
        AskMode::EveryTime => "every",
    }
}

fn parse_mode(key: &str, value: &str) -> Result<AskMode, Error> {
    Ok(match value {
        "never" => AskMode::Always,
        "first" | "first-time" => AskMode::FirstTime,
        "every" | "every-time" | "always" => AskMode::EveryTime,
        _ => return Err(Error::msg(format!("{key} is never, first or every"))),
    })
}

fn parse_on(key: &str, value: &str) -> Result<bool, Error> {
    match value {
        "on" | "true" | "yes" => Ok(true),
        "off" | "false" | "no" => Ok(false),
        _ => Err(Error::msg(format!("{key} is on or off"))),
    }
}

/// What `settings set KEY VALUE` asks for: a setting, or one for the SSH
/// key a needle names.
#[derive(Debug, PartialEq, Eq)]
enum Wanted {
    Ready(Setting),
    SshKey {
        needle: String,
        setting: Option<(bool, AskMode)>,
    },
}

fn parse_setting(key: &str, value: &str) -> Result<Wanted, Error> {
    let setting = match key {
        "cli-access" => Setting::CliAccess(parse_on(key, value)?),
        "cli-ask" => Setting::CliAsk(parse_mode(key, value)?),
        "ssh-agent" => Setting::SshAgent(parse_on(key, value)?),
        "ssh-ask" => Setting::SshDefault(parse_mode(key, value)?),
        "lock-after" => match LOCK_AFTER.iter().position(|l| *l == value) {
            Some(index) => Setting::LockAfter(index),
            None => {
                return Err(Error::msg(format!(
                    "lock-after is one of {}",
                    LOCK_AFTER.join(", ")
                )));
            }
        },
        _ => match key.strip_prefix(SSH_KEY).filter(|n| !n.is_empty()) {
            Some(needle) => {
                let setting = match value {
                    "default" => None,
                    "off" => Some((false, AskMode::FirstTime)),
                    other => Some((
                        true,
                        parse_mode(key, other).map_err(|_| {
                            Error::msg(format!("{key} is off, never, first, every or default"))
                        })?,
                    )),
                };
                return Ok(Wanted::SshKey {
                    needle: needle.to_string(),
                    setting,
                });
            }
            None => {
                return Err(Error::msg(format!(
                    "unknown setting '{key}' (cli-access, cli-ask, lock-after, ssh-agent, ssh-ask, ssh-key.ITEM)"
                )));
            }
        },
    };
    Ok(Wanted::Ready(setting))
}

fn on_off(on: bool) -> &'static str {
    if on { "on" } else { "off" }
}

/// The settings as `key<TAB>value` lines.
fn write_settings(out: &mut impl Write, now: &Current) -> Result<(), Error> {
    writeln!(out, "cli-access\t{}", on_off(now.cli_access))?;
    writeln!(out, "cli-ask\t{}", mode_name(now.cli_ask))?;
    writeln!(out, "lock-after\t{}", LOCK_AFTER[now.lock_after])?;
    writeln!(out, "ssh-agent\t{}", on_off(now.ssh_agent))?;
    writeln!(out, "ssh-ask\t{}", mode_name(now.ssh_default))?;
    let mut keys: Vec<(&str, String)> = now
        .ssh_keys
        .iter()
        .map(|(id, (on, mode))| {
            let item = id.split_once('/').map_or(id.as_str(), |(_, item)| item);
            let value = if *on { mode_name(*mode) } else { "off" };
            (item, value.to_string())
        })
        .collect();
    keys.sort();
    for (item, value) in keys {
        writeln!(out, "{SSH_KEY}{item}\t{value}")?;
    }
    Ok(())
}

pub fn run(ctx: &Ctx, out: &mut impl Write, command: &SettingsCmd) -> Result<(), Error> {
    match command {
        SettingsCmd::Show => {
            let root = ctx.root()?;
            let settings = if root.is_dir() {
                conn::open_store(root.to_path_buf())
                    .map_err(|e| Error::msg(format!("cannot open the data folder: {e}")))?
                    .read_settings()
            } else {
                serde_json::Value::Null
            };
            write_settings(out, &Current::read(&settings))
        }
        SettingsCmd::Set { key, value } => {
            let setting = match parse_setting(key, value)? {
                Wanted::Ready(setting) => setting,
                Wanted::SshKey { needle, setting } => {
                    let needle = Needle {
                        needle,
                        ..Needle::default()
                    };
                    let (_, found) = pick(ctx, &needle)?;
                    if found.kind != ItemKind::SshKey {
                        return Err(Error::msg(format!("{} is not an SSH key", found.name)));
                    }
                    Setting::SshKey {
                        id: ssh::key_id(&found.account, &found.id),
                        setting,
                    }
                }
            };
            Conn::open_or_start(ctx.socket()?)?.change_setting(setting)
        }
        SettingsCmd::ForgetApprovals => {
            Conn::open_or_start(ctx.socket()?)?.send(Request::ForgetSshApprovals);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hushjar_daemon::settings::LOCK_AFTER_SECONDS;

    #[test]
    fn keys_and_values_are_checked() {
        assert_eq!(
            parse_setting("cli-ask", "never").unwrap(),
            Wanted::Ready(Setting::CliAsk(AskMode::Always))
        );
        assert_eq!(
            parse_setting("ssh-agent", "off").unwrap(),
            Wanted::Ready(Setting::SshAgent(false))
        );
        assert_eq!(
            parse_setting("lock-after", "4h").unwrap(),
            Wanted::Ready(Setting::LockAfter(5))
        );
        assert_eq!(
            parse_setting("ssh-key.Deploy key", "off").unwrap(),
            Wanted::SshKey {
                needle: "Deploy key".into(),
                setting: Some((false, AskMode::FirstTime))
            }
        );
        assert_eq!(
            parse_setting("ssh-key.k1", "default").unwrap(),
            Wanted::SshKey {
                needle: "k1".into(),
                setting: None
            }
        );
        assert!(parse_setting("lock-after", "2h").is_err());
        assert!(parse_setting("cli-ask", "sometimes").is_err());
        assert!(parse_setting("ssh-key.", "off").is_err());
        assert!(parse_setting("theme", "dark").is_err());
        assert_eq!(LOCK_AFTER.len(), LOCK_AFTER_SECONDS.len());
    }

    #[test]
    fn settings_print_as_key_and_value() {
        let now = Current::read(&serde_json::json!({
            "prefs": { "cli_ask": "every", "lock_after": 6, "ssh_agent_enabled": false },
            "ssh_keys": { "acct/k2": { "enabled": false }, "acct/k1": { "ask": "always" } },
        }));
        let mut out = Vec::new();
        write_settings(&mut out, &now).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "cli-access\ton\ncli-ask\tevery\nlock-after\tnever\nssh-agent\toff\n\
             ssh-ask\tfirst\nssh-key.k1\tnever\nssh-key.k2\toff\n"
        );
    }
}
