//! Connects the SSH agent to the daemon: which keys are offered, and
//! approvals by each key's setting: always allow, ask the first time, or
//! ask every time. Prompts go to the app; without one they are refused.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, mpsc};
use std::time::{Duration, Instant};

use hushjar_agent::{AgentKey, Approver, KeySource, SignPurpose, SignRequest};
use hushjar_core::vault::{ItemKind, Vault};

/// How long a prompt waits for an answer before the request is refused.
pub const PROMPT_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum AskMode {
    /// Never ask: any program of the user may use the key while its
    /// account is unlocked.
    Always,
    /// Ask once; after that the key may be used until its account locks.
    FirstTime,
    EveryTime,
}

impl AskMode {
    /// In the order the app's pickers show them.
    pub const ALL: [AskMode; 3] = [AskMode::Always, AskMode::FirstTime, AskMode::EveryTime];

    pub fn as_str(self) -> &'static str {
        match self {
            AskMode::Always => "always",
            AskMode::FirstTime => "first",
            AskMode::EveryTime => "every",
        }
    }

    pub fn parse(text: &str) -> Self {
        Self::parse_or(text, AskMode::FirstTime)
    }

    /// Like [`AskMode::parse`], with `default` for anything else.
    pub fn parse_or(text: &str, default: AskMode) -> Self {
        match text {
            "always" => AskMode::Always,
            "first" => AskMode::FirstTime,
            "every" => AskMode::EveryTime,
            _ => default,
        }
    }

    /// The position in the app's pickers.
    pub fn index(self) -> i32 {
        Self::ALL.iter().position(|m| *m == self).unwrap_or(1) as i32
    }

    pub fn from_index(index: i32) -> Self {
        usize::try_from(index)
            .ok()
            .and_then(|i| Self::ALL.get(i).copied())
            .unwrap_or(AskMode::FirstTime)
    }
}

#[derive(Default)]
struct Offer {
    keys: Vec<AgentKey>,
    modes: HashMap<String, AskMode>,
    approved: HashSet<String>,
}

/// A request waiting for the user's answer.
pub struct Prompt {
    pub text: String,
    /// The requesting program's command line, what started it and its
    /// folder, one per line; empty when nothing is known.
    pub details: String,
    pub deadline: Instant,
    respond: mpsc::Sender<bool>,
}

impl Prompt {
    /// A prompt and where its answer arrives, for tests.
    #[cfg(test)]
    pub(crate) fn new(text: &str) -> (Prompt, mpsc::Receiver<bool>) {
        let (respond, answer) = mpsc::channel();
        let prompt = Prompt {
            text: text.into(),
            details: String::new(),
            deadline: Instant::now() + PROMPT_TIMEOUT,
            respond,
        };
        (prompt, answer)
    }

    pub fn answer(&self, allow: bool) {
        let _ = self.respond.send(allow);
    }
}

pub struct Bridge {
    offer: Mutex<Offer>,
    /// One prompt per key at a time; others wait for its answer.
    prompt_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    show: Box<dyn Fn(Prompt) + Send + Sync>,
    unlock: Box<dyn Fn(mpsc::Sender<()>) + Send + Sync>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl Bridge {
    /// `show` hands a prompt to the UI; it is called on agent threads.
    pub fn new(
        show: impl Fn(Prompt) + Send + Sync + 'static,
        unlock: impl Fn(mpsc::Sender<()>) + Send + Sync + 'static,
    ) -> Self {
        Self {
            offer: Mutex::new(Offer::default()),
            prompt_locks: Mutex::new(HashMap::new()),
            show: Box::new(show),
            unlock: Box::new(unlock),
        }
    }

    /// Replaces the keys on offer. Approvals for keys no longer offered (for
    /// example because their account locked) are forgotten.
    pub fn set_keys(&self, keys: Vec<AgentKey>, modes: HashMap<String, AskMode>) {
        let mut offer = lock(&self.offer);
        offer.approved.retain(|id| {
            keys.iter().any(|k| k.id == *id) && modes.get(id) != Some(&AskMode::EveryTime)
        });
        offer.keys = keys;
        offer.modes = modes;
    }

    /// Puts every "first time" key back to asking.
    pub fn forget_approvals(&self) {
        lock(&self.offer).approved.clear();
    }

    pub fn key_count(&self) -> usize {
        lock(&self.offer).keys.len()
    }
}

impl KeySource for Bridge {
    fn request_keys(&self) -> Vec<AgentKey> {
        let keys = self.keys();
        if !keys.is_empty() {
            return keys;
        }
        // Only the connection thread waits. The dispatcher must be free to
        // publish the newly unlocked keys before it wakes us.
        let (ready, wait) = mpsc::channel();
        (self.unlock)(ready);
        if wait.recv_timeout(PROMPT_TIMEOUT).is_ok() {
            self.keys()
        } else {
            Vec::new()
        }
    }

    fn keys(&self) -> Vec<AgentKey> {
        lock(&self.offer).keys.clone()
    }
}

impl Approver for Bridge {
    fn approve(&self, request: &SignRequest) -> bool {
        let id = request.key_id.clone();
        let key_lock = lock(&self.prompt_locks)
            .entry(id.clone())
            .or_default()
            .clone();
        let _one_prompt = lock(&key_lock);
        let mode = {
            let offer = lock(&self.offer);
            let mode = offer.modes.get(&id).copied().unwrap_or(AskMode::FirstTime);
            if mode == AskMode::Always || mode == AskMode::FirstTime && offer.approved.contains(&id)
            {
                return true;
            }
            mode
        };
        let (tx, rx) = mpsc::channel();
        (self.show)(Prompt {
            text: describe(request),
            details: details(&request.peer),
            deadline: Instant::now() + PROMPT_TIMEOUT,
            respond: tx,
        });
        let allowed = rx.recv_timeout(PROMPT_TIMEOUT).unwrap_or(false);
        if allowed && mode == AskMode::FirstTime {
            let mut offer = lock(&self.offer);
            if offer.keys.iter().any(|k| k.id == id) {
                offer.approved.insert(id);
            }
        }
        allowed
    }
}

/// Each key's setting ("account/item" ID): offered or not, and when to ask.
pub fn key_settings(settings: &serde_json::Value) -> HashMap<String, (bool, AskMode)> {
    let mut out = HashMap::new();
    if let Some(keys) = settings.get("ssh_keys").and_then(|v| v.as_object()) {
        for (id, value) in keys {
            let enabled = value
                .get("enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let mode = AskMode::parse(value.get("ask").and_then(|v| v.as_str()).unwrap_or("first"));
            out.insert(id.clone(), (enabled, mode));
        }
    }
    out
}

/// Where the daemon's SSH agent listens: the Unix socket, or on Windows the
/// named pipe. `None` when this system has no place for it.
pub fn agent_socket_path() -> Option<std::path::PathBuf> {
    hushjar_agent::default_socket_path()
}

/// The ID of an SSH key in the settings and the agent.
pub fn key_id(account: &str, item: &str) -> String {
    format!("{account}/{item}")
}

/// What the app shows about the agent.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Status {
    /// The socket (or pipe) it listens on, or why it does not run.
    pub socket: Result<String, String>,
    /// How many keys it offers.
    pub keys: usize,
}

/// The daemon's SSH agent: the listener, the keys on offer and their
/// settings, read from the settings file.
pub(crate) struct Host {
    pub bridge: Arc<Bridge>,
    agent: Result<hushjar_agent::Agent, String>,
    /// Whether this daemon may run an agent at all (not in tests).
    allowed: bool,
    enabled: Option<bool>,
    default_mode: AskMode,
    keys: HashMap<String, (bool, AskMode)>,
}

impl Host {
    pub fn new(bridge: Arc<Bridge>, allowed: bool) -> Self {
        Self {
            bridge,
            agent: Err("disabled in Settings".into()),
            allowed,
            enabled: None,
            default_mode: AskMode::FirstTime,
            keys: HashMap::new(),
        }
    }

    /// Reads the settings again, starting or stopping the agent when it was
    /// switched on or off.
    pub fn reload(&mut self, settings: &serde_json::Value) {
        let prefs = settings.get("prefs");
        let enabled = self.allowed
            && prefs
                .and_then(|p| p.get("ssh_agent_enabled"))
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
        self.default_mode = AskMode::parse(
            prefs
                .and_then(|p| p.get("ssh_default"))
                .and_then(|v| v.as_str())
                .unwrap_or("first"),
        );
        self.keys = key_settings(settings);
        if self.enabled != Some(enabled) {
            self.enabled = Some(enabled);
            // Stop the old listener before a new one takes the socket.
            self.agent = Err(String::new());
            self.agent = if enabled {
                start_agent(&self.bridge)
            } else {
                Err("disabled in Settings".into())
            };
        }
    }

    /// Offers the SSH keys of the unlocked vaults that are switched on.
    pub fn offer<'a>(&self, vaults: impl Iterator<Item = (&'a str, &'a Vault)>) {
        let mut keys = Vec::new();
        let mut modes = HashMap::new();
        if self.agent.is_ok() {
            for (account, vault) in vaults {
                for item in vault.items.iter().filter(|i| {
                    i.kind == ItemKind::SshKey && !i.deleted && !i.ssh_key.private_key.is_empty()
                }) {
                    let id = key_id(account, &item.id);
                    let (enabled, mode) = self
                        .keys
                        .get(&id)
                        .copied()
                        .unwrap_or((true, self.default_mode));
                    if enabled {
                        keys.push(AgentKey {
                            id: id.clone(),
                            name: item.name.clone(),
                            private_key_openssh: hushjar_agent::Zeroizing::new(
                                item.ssh_key.private_key.clone(),
                            ),
                        });
                        modes.insert(id, mode);
                    }
                }
            }
        }
        self.bridge.set_keys(keys, modes);
    }

    pub fn status(&self) -> Status {
        Status {
            socket: match &self.agent {
                Ok(agent) => Ok(agent.socket_path().display().to_string()),
                Err(e) => Err(e.clone()),
            },
            keys: self.bridge.key_count(),
        }
    }
}

fn start_agent(bridge: &Arc<Bridge>) -> Result<hushjar_agent::Agent, String> {
    let path = agent_socket_path().ok_or("no SSH agent socket is available on this system")?;
    hushjar_agent::Agent::start(&path, bridge.clone(), bridge.clone()).map_err(|e| e.to_string())
}

/// "ssh (pid 4242) wants to use “Deploy key” to log in as git on SHA256:…".
fn describe(request: &SignRequest) -> String {
    let program = request
        .peer
        .exe
        .as_ref()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().to_string())
        .or_else(|| {
            request
                .peer
                .cmdline
                .as_ref()
                .map(|c| c.chars().take(40).collect())
        })
        .unwrap_or_else(|| "A program".into());
    let program = match request.peer.pid {
        Some(pid) => format!("{program} (pid {pid})"),
        None => program,
    };
    let action = match &request.purpose {
        SignPurpose::Login { user } => {
            let host = request
                .host
                .as_ref()
                .map(|h| format!(" on the server {}", short(&h.fingerprint)))
                .unwrap_or_default();
            format!("to log in as {user}{host}")
        }
        SignPurpose::Sshsig { namespace } if namespace == "git" => "to sign with Git".to_string(),
        SignPurpose::Sshsig { namespace } => format!("to sign data ({namespace})"),
        SignPurpose::Other => "to sign data".to_string(),
    };
    let forwarded = if request.forwarded {
        ", through a forwarded connection"
    } else {
        ""
    };
    format!(
        "{program} wants to use “{}” {action}{forwarded}.",
        request.key_name
    )
}

/// Longest command line shown, in characters.
const MAX_SHOWN: usize = 300;

/// The lines under the prompt's sentence:
///
/// ```text
/// Program: /usr/bin/ssh
/// Command: ssh -T git@github.com
/// Started by: git push origin main
/// Folder: ~/src/project
/// ```
///
/// The program path comes from the system; command lines are what the
/// processes say about themselves.
pub(crate) fn details(peer: &hushjar_agent::PeerInfo) -> String {
    let mut lines = Vec::new();
    if let Some(exe) = &peer.exe {
        lines.push(format!("Program: {}", home_relative(exe)));
    }
    if let Some(cmdline) = &peer.cmdline {
        lines.push(format!("Command: {}", clip(cmdline)));
    }
    for ancestor in &peer.ancestors {
        let what = ancestor
            .cmdline
            .as_deref()
            .map(clip)
            .or_else(|| ancestor.exe.as_deref().map(home_relative));
        if let Some(what) = what {
            lines.push(format!("Started by: {what}"));
        }
    }
    if let Some(cwd) = &peer.cwd {
        lines.push(format!("Folder: {}", home_relative(cwd)));
    }
    lines.join("\n")
}

fn clip(text: &str) -> String {
    let cut: String = text.chars().take(MAX_SHOWN).collect();
    if cut.len() < text.len() {
        format!("{cut}…")
    } else {
        cut
    }
}

/// A path with the home folder written as `~`.
pub fn home_relative(path: &std::path::Path) -> String {
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .filter(|h| !h.is_empty())
        .map(std::path::PathBuf::from);
    match home.as_deref().and_then(|h| path.strip_prefix(h).ok()) {
        Some(rest) if rest.as_os_str().is_empty() => "~".into(),
        Some(rest) => format!("~{}{}", std::path::MAIN_SEPARATOR, rest.display()),
        None => path.display().to_string(),
    }
}

fn short(fingerprint: &str) -> String {
    let cut: String = fingerprint.chars().take(20).collect();
    if cut.len() < fingerprint.len() {
        format!("{cut}…")
    } else {
        cut
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hushjar_agent::{PeerInfo, Zeroizing};

    fn request(id: &str) -> SignRequest {
        SignRequest {
            key_id: id.into(),
            key_name: "Deploy key".into(),
            fingerprint: "SHA256:x".into(),
            peer: PeerInfo {
                pid: Some(7),
                uid: 1000,
                exe: Some("/usr/bin/ssh".into()),
                ..PeerInfo::default()
            },
            host: None,
            forwarded: false,
            forwarded_via: vec![],
            purpose: SignPurpose::Login { user: "git".into() },
        }
    }

    fn key(id: &str) -> AgentKey {
        AgentKey {
            id: id.into(),
            name: "k".into(),
            private_key_openssh: Zeroizing::new(String::new()),
        }
    }

    /// A bridge whose prompts are answered with `answer` and counted.
    fn bridge(answer: bool) -> (Arc<Bridge>, Arc<Mutex<usize>>) {
        let shown = Arc::new(Mutex::new(0));
        let counter = shown.clone();
        let bridge = Bridge::new(
            move |prompt| {
                *counter.lock().unwrap() += 1;
                prompt.answer(answer);
            },
            drop,
        );
        (Arc::new(bridge), shown)
    }

    #[test]
    fn details_show_the_command_what_started_it_and_the_folder() {
        let home = std::env::var("HOME").unwrap_or_default();
        let peer = PeerInfo {
            pid: Some(7),
            exe: Some("/usr/bin/ssh".into()),
            cmdline: Some("ssh -T git@example.invalid".into()),
            cwd: Some(format!("{home}/src/project").into()),
            ancestors: vec![hushjar_agent::ProcessInfo {
                pid: 6,
                exe: Some("/usr/bin/git".into()),
                cmdline: Some("git push origin main".into()),
            }],
            ..PeerInfo::default()
        };
        let folder = if home.is_empty() {
            "/src/project".to_string()
        } else {
            "~/src/project".to_string()
        };
        #[cfg(unix)]
        assert_eq!(
            details(&peer),
            format!(
                "Program: /usr/bin/ssh\nCommand: ssh -T git@example.invalid\n\
                 Started by: git push origin main\nFolder: {folder}"
            )
        );
        assert_eq!(details(&PeerInfo::default()), "");
        let long = PeerInfo {
            cmdline: Some("x".repeat(400)),
            ..PeerInfo::default()
        };
        assert_eq!(
            details(&long).chars().count(),
            "Command: ".len() + MAX_SHOWN + 1
        );
    }

    #[test]
    fn first_time_asks_once_until_the_key_goes_away() {
        let (b, shown) = bridge(true);
        b.set_keys(
            vec![key("a")],
            HashMap::from([("a".into(), AskMode::FirstTime)]),
        );
        assert!(b.approve(&request("a")));
        assert!(b.approve(&request("a")));
        assert_eq!(*shown.lock().unwrap(), 1);
        // Locking removes the key; offering it again asks again.
        b.set_keys(vec![], HashMap::new());
        b.set_keys(
            vec![key("a")],
            HashMap::from([("a".into(), AskMode::FirstTime)]),
        );
        assert!(b.approve(&request("a")));
        assert_eq!(*shown.lock().unwrap(), 2);
    }

    #[test]
    fn always_never_asks() {
        let (b, shown) = bridge(false);
        b.set_keys(
            vec![key("a")],
            HashMap::from([("a".into(), AskMode::Always)]),
        );
        assert!(b.approve(&request("a")));
        assert!(b.approve(&request("a")));
        assert_eq!(*shown.lock().unwrap(), 0);
    }

    #[test]
    fn modes_keep_their_names_and_places() {
        for mode in AskMode::ALL {
            assert_eq!(AskMode::parse(mode.as_str()), mode);
            assert_eq!(AskMode::from_index(mode.index()), mode);
        }
        assert_eq!(AskMode::parse("unknown"), AskMode::FirstTime);
        assert_eq!(AskMode::from_index(7), AskMode::FirstTime);
    }

    #[test]
    fn every_time_always_asks() {
        let (b, shown) = bridge(true);
        b.set_keys(
            vec![key("a")],
            HashMap::from([("a".into(), AskMode::EveryTime)]),
        );
        assert!(b.approve(&request("a")));
        assert!(b.approve(&request("a")));
        assert_eq!(*shown.lock().unwrap(), 2);
    }

    #[test]
    fn denial_is_not_remembered() {
        let (b, shown) = bridge(false);
        b.set_keys(vec![key("a")], HashMap::new());
        assert!(!b.approve(&request("a")));
        assert!(!b.approve(&request("a")));
        assert_eq!(*shown.lock().unwrap(), 2);
    }

    #[test]
    fn prompt_text() {
        assert_eq!(
            describe(&request("a")),
            "ssh (pid 7) wants to use “Deploy key” to log in as git."
        );
    }
}
