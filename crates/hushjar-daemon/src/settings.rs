//! The settings the daemon itself reads from the settings file, and the
//! changes other clients than the app make to them
//! ([`crate::daemon::Request::ChangeSetting`]). A change that loosens the
//! protection the user chose needs the user's OK (see
//! `Dispatcher::check_setting`).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::ssh::{AskMode, key_settings};

/// The "Lock after" choices of the settings, in seconds (`None`: only when
/// Hushjar quits), indexed by the `lock_after` preference.
pub const LOCK_AFTER_SECONDS: [Option<u64>; 7] = [
    Some(60),
    Some(5 * 60),
    Some(15 * 60),
    Some(30 * 60),
    Some(60 * 60),
    Some(4 * 60 * 60),
    None,
];

/// The app's default "Lock after" choice: 15 minutes.
pub const DEFAULT_LOCK_AFTER: usize = 2;

/// One change to the settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Setting {
    /// Runs the SSH agent, or not.
    SshAgent(bool),
    /// When SSH keys without a setting of their own ask.
    SshDefault(AskMode),
    /// One SSH key's setting, by its "account/item" ID: offered or not and
    /// when it asks. `None` makes the key follow the default again.
    SshKey {
        id: String,
        setting: Option<(bool, AskMode)>,
    },
    /// Lets `huja` use the vault, or not.
    CliAccess(bool),
    /// When `huja` asks the app before it reads or changes an item.
    CliAsk(AskMode),
    /// Locks the accounts after this long without use: an index into
    /// [`LOCK_AFTER_SECONDS`].
    LockAfter(usize),
}

/// How strict an approval setting is: higher asks more.
fn strictness(mode: AskMode) -> u8 {
    match mode {
        AskMode::Always => 0,
        AskMode::FirstTime => 1,
        AskMode::EveryTime => 2,
    }
}

/// The settings as the daemon reads them, with the app's defaults.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Current {
    pub ssh_agent: bool,
    pub ssh_default: AskMode,
    pub cli_access: bool,
    pub cli_ask: AskMode,
    /// Index into [`LOCK_AFTER_SECONDS`].
    pub lock_after: usize,
    /// Each SSH key's own setting.
    pub ssh_keys: Vec<(String, (bool, AskMode))>,
}

impl Current {
    pub fn read(settings: &Value) -> Current {
        let prefs = settings.get("prefs");
        let pref = |key: &str| prefs.and_then(|p| p.get(key));
        let mut ssh_keys: Vec<(String, (bool, AskMode))> =
            key_settings(settings).into_iter().collect();
        ssh_keys.sort_by(|a, b| a.0.cmp(&b.0));
        Current {
            ssh_agent: pref("ssh_agent_enabled")
                .and_then(Value::as_bool)
                .unwrap_or(true),
            ssh_default: AskMode::parse(
                pref("ssh_default")
                    .and_then(Value::as_str)
                    .unwrap_or("first"),
            ),
            cli_access: pref("cli_access").and_then(Value::as_bool).unwrap_or(true),
            cli_ask: pref("cli_ask")
                .and_then(Value::as_str)
                .map_or(AskMode::Always, |t| AskMode::parse_or(t, AskMode::Always)),
            lock_after: pref("lock_after")
                .and_then(Value::as_u64)
                .map(|i| i as usize)
                .filter(|i| *i < LOCK_AFTER_SECONDS.len())
                .unwrap_or(DEFAULT_LOCK_AFTER),
            ssh_keys,
        }
    }

    /// What an SSH key does now: offered or not, and when it asks.
    pub fn ssh_key(&self, id: &str) -> (bool, AskMode) {
        self.ssh_keys
            .iter()
            .find(|(k, _)| k == id)
            .map_or((true, self.ssh_default), |(_, s)| *s)
    }
}

/// Longer than `b`, where `None` (never) is the longest.
fn longer(a: Option<u64>, b: Option<u64>) -> bool {
    match (a, b) {
        (None, None) => false,
        (None, Some(_)) => true,
        (Some(_), None) => false,
        (Some(a), Some(b)) => a > b,
    }
}

impl Setting {
    /// Whether the change lets something happen with fewer questions, or
    /// at all, compared with `now`.
    pub fn loosens(&self, now: &Current) -> bool {
        match self {
            Setting::SshAgent(on) => *on && !now.ssh_agent,
            Setting::SshDefault(mode) => strictness(*mode) < strictness(now.ssh_default),
            Setting::SshKey { id, setting } => {
                let (was_on, was) = now.ssh_key(id);
                let (on, mode) = setting.unwrap_or((true, now.ssh_default));
                on && (!was_on || strictness(mode) < strictness(was))
            }
            Setting::CliAccess(on) => *on && !now.cli_access,
            Setting::CliAsk(mode) => strictness(*mode) < strictness(now.cli_ask),
            Setting::LockAfter(index) => longer(
                LOCK_AFTER_SECONDS.get(*index).copied().flatten(),
                LOCK_AFTER_SECONDS[now.lock_after],
            ),
        }
    }

    /// Writes the change into the settings file's contents, keeping
    /// everything else.
    pub fn apply(&self, settings: &mut Value) -> Result<(), String> {
        if !settings.is_object() {
            *settings = json!({});
        }
        if let Setting::SshKey { id, setting } = self {
            if !settings.get("ssh_keys").is_some_and(Value::is_object) {
                settings["ssh_keys"] = json!({});
            }
            let keys = settings["ssh_keys"].as_object_mut().expect("an object");
            match setting {
                Some((enabled, mode)) => {
                    keys.insert(
                        id.clone(),
                        json!({ "enabled": enabled, "ask": mode.as_str() }),
                    );
                }
                None => {
                    keys.remove(id);
                }
            }
            return Ok(());
        }
        if !settings.get("prefs").is_some_and(Value::is_object) {
            settings["prefs"] = json!({});
        }
        let prefs = &mut settings["prefs"];
        match self {
            Setting::SshAgent(on) => prefs["ssh_agent_enabled"] = json!(on),
            Setting::SshDefault(mode) => prefs["ssh_default"] = json!(mode.as_str()),
            Setting::CliAccess(on) => prefs["cli_access"] = json!(on),
            Setting::CliAsk(mode) => prefs["cli_ask"] = json!(mode.as_str()),
            Setting::LockAfter(index) => {
                if *index >= LOCK_AFTER_SECONDS.len() {
                    return Err("no such lock time".into());
                }
                prefs["lock_after"] = json!(index);
            }
            Setting::SshKey { .. } => {}
        }
        Ok(())
    }

    /// What the change does, to follow "huja wants to …" in the app's
    /// question. `key_name` names an SSH key by its ID.
    pub fn describe(&self, key_name: impl Fn(&str) -> Option<String>) -> String {
        let asking = |mode: AskMode| match mode {
            AskMode::Always => "without asking",
            AskMode::FirstTime => "after asking the first time",
            AskMode::EveryTime => "asking every time",
        };
        match self {
            Setting::SshAgent(on) => format!("turn the SSH agent {}", on_off(*on)),
            Setting::SshDefault(mode) => format!("let SSH keys be used {}", asking(*mode)),
            Setting::SshKey { id, setting } => {
                let key = key_name(id)
                    .map(|n| format!("\u{201c}{n}\u{201d}"))
                    .unwrap_or_else(|| "an SSH key".into());
                match setting {
                    None => format!("let {key} follow the default SSH key setting"),
                    Some((false, _)) => format!("stop offering the SSH key {key}"),
                    Some((true, mode)) => {
                        format!("let the SSH key {key} be used {}", asking(*mode))
                    }
                }
            }
            Setting::CliAccess(on) => format!("turn command-line access {}", on_off(*on)),
            Setting::CliAsk(mode) => format!("use items {}", asking(*mode)),
            Setting::LockAfter(index) => match LOCK_AFTER_SECONDS.get(*index).copied().flatten() {
                Some(seconds) => format!("lock the accounts after {}", duration(seconds)),
                None => "keep the accounts unlocked until Hushjar quits".into(),
            },
        }
    }
}

fn on_off(on: bool) -> &'static str {
    if on { "on" } else { "off" }
}

fn duration(seconds: u64) -> String {
    match seconds {
        s if s % 3600 == 0 && s / 3600 == 1 => "1 hour".into(),
        s if s % 3600 == 0 => format!("{} hours", s / 3600),
        60 => "1 minute".into(),
        s => format!("{} minutes", s / 60),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_follow_the_app() {
        let now = Current::read(&Value::Null);
        assert!(now.ssh_agent && now.cli_access);
        assert_eq!(now.ssh_default, AskMode::FirstTime);
        assert_eq!(now.cli_ask, AskMode::Always);
        assert_eq!(now.lock_after, DEFAULT_LOCK_AFTER);
        let bad = json!({ "prefs": { "lock_after": 99, "cli_ask": "sometimes" } });
        assert_eq!(Current::read(&bad), now);
    }

    #[test]
    fn loosening_is_told_from_tightening() {
        let settings = json!({
            "prefs": { "cli_ask": "first", "ssh_default": "every", "ssh_agent_enabled": false,
                       "lock_after": 2 },
            "ssh_keys": { "a/k": { "enabled": false, "ask": "every" } },
        });
        let now = Current::read(&settings);
        assert!(Setting::CliAsk(AskMode::Always).loosens(&now));
        assert!(!Setting::CliAsk(AskMode::EveryTime).loosens(&now));
        assert!(!Setting::CliAsk(AskMode::FirstTime).loosens(&now));
        assert!(Setting::SshDefault(AskMode::FirstTime).loosens(&now));
        assert!(Setting::SshAgent(true).loosens(&now));
        assert!(!Setting::SshAgent(false).loosens(&now));
        assert!(!Setting::CliAccess(false).loosens(&now));
        assert!(Setting::LockAfter(6).loosens(&now));
        assert!(Setting::LockAfter(3).loosens(&now));
        assert!(!Setting::LockAfter(0).loosens(&now));
        // Offering a key that was off loosens, even when it asks every time.
        let key = |setting| Setting::SshKey {
            id: "a/k".into(),
            setting,
        };
        assert!(key(Some((true, AskMode::EveryTime))).loosens(&now));
        assert!(!key(Some((false, AskMode::Always))).loosens(&now));
        assert!(key(None).loosens(&now));
        // A key that follows the default "every time".
        let other = Setting::SshKey {
            id: "a/other".into(),
            setting: Some((true, AskMode::FirstTime)),
        };
        assert!(other.loosens(&now));
    }

    #[test]
    fn changes_keep_the_other_settings() {
        let mut settings = json!({ "prefs": { "theme": "dark" }, "generator": { "length": 20 } });
        Setting::CliAsk(AskMode::EveryTime)
            .apply(&mut settings)
            .unwrap();
        Setting::LockAfter(6).apply(&mut settings).unwrap();
        Setting::SshKey {
            id: "a/k".into(),
            setting: Some((false, AskMode::FirstTime)),
        }
        .apply(&mut settings)
        .unwrap();
        assert_eq!(settings["prefs"]["theme"], "dark");
        assert_eq!(settings["generator"]["length"], 20);
        let now = Current::read(&settings);
        assert_eq!(now.cli_ask, AskMode::EveryTime);
        assert_eq!(now.lock_after, 6);
        assert_eq!(now.ssh_key("a/k"), (false, AskMode::FirstTime));
        Setting::SshKey {
            id: "a/k".into(),
            setting: None,
        }
        .apply(&mut settings)
        .unwrap();
        assert!(Current::read(&settings).ssh_keys.is_empty());
        assert!(Setting::LockAfter(7).apply(&mut settings).is_err());
    }

    #[test]
    fn descriptions_read_as_sentences() {
        let name = |_: &str| Some("Deploy".to_string());
        assert_eq!(
            Setting::CliAsk(AskMode::Always).describe(name),
            "use items without asking"
        );
        assert_eq!(
            Setting::LockAfter(4).describe(name),
            "lock the accounts after 1 hour"
        );
        assert_eq!(
            Setting::LockAfter(5).describe(name),
            "lock the accounts after 4 hours"
        );
        assert_eq!(
            Setting::LockAfter(1).describe(name),
            "lock the accounts after 5 minutes"
        );
        assert_eq!(
            Setting::SshKey {
                id: "a/k".into(),
                setting: Some((true, AskMode::EveryTime))
            }
            .describe(name),
            "let the SSH key \u{201c}Deploy\u{201d} be used asking every time"
        );
    }
}
