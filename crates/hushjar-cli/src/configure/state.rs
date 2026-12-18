//! What `huja configure` shows and how keys and the daemon's messages
//! change it, without a terminal: the runner hands in key presses and
//! messages, and sends the requests this leaves in [`App::take_effects`].

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use hushjar_core::store::Profile;
use hushjar_core::vault::ItemKind;
use hushjar_daemon::daemon::{AccountInfo, Message, Request};
use hushjar_daemon::settings::{Current, Setting};
use hushjar_daemon::ssh::{self, AskMode, Status as SshStatus};
use hushjar_daemon::worker::{Command, Event};
use zeroize::Zeroizing;

use super::sign_in::{Outcome, SignIn};

/// Keys pressed this soon after a question appears do not answer it: they
/// were meant for what was open before.
pub const ARMING: Duration = Duration::from_millis(600);

/// The "Lock after" choices, in the order of
/// [`hushjar_daemon::settings::LOCK_AFTER_SECONDS`].
pub const LOCK_AFTER: [&str; 7] = [
    "1 minute",
    "5 minutes",
    "15 minutes",
    "30 minutes",
    "1 hour",
    "4 hours",
    "Never",
];

const ASK_MODES: [AskMode; 3] = [AskMode::Always, AskMode::FirstTime, AskMode::EveryTime];

/// Room for a password without reallocating, so no partial copies are
/// left behind in freed memory while it is typed.
pub fn secret() -> Zeroizing<String> {
    Zeroizing::new(String::with_capacity(256))
}

/// Typing into a text field: characters, Backspace, Ctrl-U to clear.
pub fn edit_text(text: &mut String, key: KeyEvent) {
    match key.code {
        KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => text.clear(),
        KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => text.push(c),
        KeyCode::Backspace => {
            text.pop();
        }
        _ => {}
    }
}

pub fn mode_label(mode: AskMode) -> &'static str {
    match mode {
        AskMode::Always => "Never",
        AskMode::FirstTime => "First time",
        AskMode::EveryTime => "Every time",
    }
}

fn on_off(on: bool) -> &'static str {
    if on { "On" } else { "Off" }
}

/// What the runner does for the state.
pub enum Effect {
    Send(Request),
    /// Read the settings file again and hand it to [`App::set_settings`].
    ReloadSettings,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    Accounts,
    Settings,
}

pub struct Account {
    pub profile: Profile,
    pub unlocked: bool,
}

/// A question for the user.
pub struct Ask {
    pub id: u64,
    pub text: String,
    pub details: String,
    pub deadline: Instant,
    /// Keys before this do not answer.
    pub armed_at: Instant,
}

/// The SSH agent waits for an account to be unlocked.
pub struct SshWait {
    pub id: u64,
    pub deadline: Instant,
    /// Among the locked accounts.
    pub selected: usize,
}

/// A row of the Settings tab.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Row {
    SshAgent,
    SshDefault,
    /// An SSH key's own setting, by its "account/item" ID.
    Key(String),
    CliAccess,
    CliAsk,
    LockAfter,
    Forget,
}

/// An SSH key's name and account, from the listing.
pub struct KeyInfo {
    pub name: String,
    pub account: String,
}

pub struct PasswordDialog {
    pub account: String,
    /// The account is unlocked: the password is checked, which lets this
    /// client change settings without asking.
    pub verify: bool,
    pub input: Zeroizing<String>,
    pub error: Option<String>,
    pub busy: bool,
}

pub enum Confirmed {
    SignOut(String),
    Remove(String),
    Setting(Setting),
}

pub struct Choice {
    pub title: String,
    pub options: Vec<(String, Setting)>,
    pub selected: usize,
}

pub enum Dialog {
    Password(PasswordDialog),
    Confirm { text: String, action: Confirmed },
    Choice(Choice),
    SignIn(Box<SignIn>),
}

pub struct Note {
    pub text: String,
    pub error: bool,
}

pub struct App {
    pub tab: Tab,
    pub accounts: Vec<Account>,
    pub account_row: usize,
    pub settings: Current,
    pub keys: HashMap<String, KeyInfo>,
    /// Why the SSH keys could not be listed.
    pub list_problem: Option<String>,
    pub setting_row: usize,
    pub ssh: Option<SshStatus>,
    pub asks: VecDeque<Ask>,
    pub ssh_wait: Option<SshWait>,
    pub dialog: Option<Dialog>,
    pub note: Option<Note>,
    pub quit: bool,
    /// Set when the daemon went away.
    pub closed: Option<String>,
    effects: Vec<Effect>,
    pending_setting: bool,
    pending_list: bool,
    list_stale: bool,
}

impl App {
    /// Subscribes as a terminal approver and lists the SSH keys.
    pub fn new(accounts: Vec<AccountInfo>, settings: Current) -> App {
        App {
            tab: Tab::Accounts,
            accounts: accounts
                .into_iter()
                .map(|a| Account {
                    profile: a.profile,
                    unlocked: a.unlocked,
                })
                .collect(),
            account_row: 0,
            settings,
            keys: HashMap::new(),
            list_problem: None,
            setting_row: 0,
            ssh: None,
            asks: VecDeque::new(),
            ssh_wait: None,
            dialog: None,
            note: None,
            quit: false,
            closed: None,
            effects: vec![Effect::Send(Request::SubscribeApprover)],
            pending_setting: false,
            pending_list: false,
            list_stale: true,
        }
    }

    pub fn take_effects(&mut self) -> Vec<Effect> {
        std::mem::take(&mut self.effects)
    }

    fn send(&mut self, request: Request) {
        self.effects.push(Effect::Send(request));
    }

    fn command(&mut self, account: &str, command: Command) {
        self.send(Request::Account {
            account: account.to_string(),
            command,
        });
    }

    fn info(&mut self, text: impl Into<String>) {
        self.note = Some(Note {
            text: text.into(),
            error: false,
        });
    }

    fn error(&mut self, text: impl Into<String>) {
        self.note = Some(Note {
            text: text.into(),
            error: true,
        });
    }

    pub fn set_settings(&mut self, settings: Current) {
        self.settings = settings;
        self.setting_row = self.setting_row.min(self.rows().len() - 1);
    }

    fn account(&self, id: &str) -> Option<&Account> {
        self.accounts.iter().find(|a| a.profile.id == id)
    }

    fn email(&self, id: &str) -> String {
        self.account(id)
            .map(|a| a.profile.email.clone())
            .unwrap_or_else(|| "an account".into())
    }

    pub fn locked(&self) -> Vec<&Account> {
        self.accounts.iter().filter(|a| !a.unlocked).collect()
    }

    // ---- The daemon's messages ----

    pub fn message(&mut self, message: Message, now: Instant) {
        match message {
            Message::Event { account, event } => self.event(account, event, now),
            Message::AccountAdded { profile } => {
                self.upsert(*profile, false);
                self.list_stale = true;
            }
            Message::Items { items, .. } => {
                self.pending_list = false;
                self.list_problem = None;
                self.keys = items
                    .into_iter()
                    .filter(|i| i.kind == ItemKind::SshKey && !i.deleted)
                    .map(|i| {
                        let account = self.email(&i.account);
                        (
                            ssh::key_id(&i.account, &i.id),
                            KeyInfo {
                                name: i.name,
                                account,
                            },
                        )
                    })
                    .collect();
                self.setting_row = self.setting_row.min(self.rows().len() - 1);
            }
            Message::Denied { message } => {
                if self.pending_setting {
                    self.pending_setting = false;
                    self.error(message);
                } else if self.pending_list {
                    self.pending_list = false;
                    self.list_problem = Some(message);
                } else {
                    self.error(message);
                }
            }
            Message::SshStatus(status) => self.ssh = Some(status),
            Message::SshUnlock { id } => {
                self.ssh_wait = Some(SshWait {
                    id,
                    deadline: now + ssh::PROMPT_TIMEOUT,
                    selected: 0,
                });
            }
            Message::Ask { id, text, details } => self.asks.push_back(Ask {
                id,
                text,
                details,
                deadline: now + ssh::PROMPT_TIMEOUT,
                armed_at: now + ARMING,
            }),
            Message::AskDone { id } => self.ask_done(id, now),
            Message::Asking => self.info("Waiting for your OK in Hushjar's window…"),
            Message::SettingsChanged => {
                self.effects.push(Effect::ReloadSettings);
                if self.pending_setting {
                    self.pending_setting = false;
                    self.info("Saved");
                }
            }
            Message::Closing => self.closed = Some("the Hushjar daemon stopped".into()),
            Message::Welcome { .. }
            | Message::Show
            | Message::Item { .. }
            | Message::Sends { .. }
            | Message::Send { .. } => {}
        }
    }

    fn ask_done(&mut self, id: u64, now: Instant) {
        let front = self.asks.front().map(|a| a.id);
        self.asks.retain(|a| a.id != id);
        self.rearm(front, now);
        if self.ssh_wait.as_ref().is_some_and(|w| w.id == id) {
            self.ssh_wait = None;
        }
    }

    /// A question that comes to the front is armed afresh, so a key meant
    /// for the one before does not answer it.
    fn rearm(&mut self, front_before: Option<u64>, now: Instant) {
        if let Some(ask) = self.asks.front_mut()
            && Some(ask.id) != front_before
        {
            ask.armed_at = ask.armed_at.max(now + ARMING);
        }
    }

    fn upsert(&mut self, profile: Profile, unlocked: bool) {
        match self
            .accounts
            .iter_mut()
            .find(|a| a.profile.id == profile.id)
        {
            Some(account) => {
                account.profile = profile;
                account.unlocked |= unlocked;
            }
            None => self.accounts.push(Account { profile, unlocked }),
        }
    }

    fn set_unlocked(&mut self, id: &str, unlocked: bool) {
        if let Some(account) = self.accounts.iter_mut().find(|a| a.profile.id == id) {
            account.unlocked = unlocked;
        }
        self.list_stale = true;
    }

    fn event(&mut self, account: String, event: Event, now: Instant) {
        if let Some(Dialog::SignIn(flow)) = &mut self.dialog
            && flow.target == account
        {
            let (requests, outcome) = flow.event(event.clone(), now);
            for request in requests {
                self.send(request);
            }
            if let Outcome::Done(profile) = outcome {
                self.dialog = None;
                self.info(format!("Signed in to {}", profile.email));
                self.upsert(*profile, true);
                self.list_stale = true;
            }
        }
        if account.is_empty() {
            return;
        }
        let dialog_busy = matches!(
            &self.dialog,
            Some(Dialog::Password(p)) if p.account == account && p.busy
        );
        match event {
            Event::Unlocked { .. } | Event::Synced { .. } | Event::SignedIn { .. } => {
                let fresh = self.account(&account).is_some_and(|a| !a.unlocked);
                self.set_unlocked(&account, true);
                if matches!(&self.dialog, Some(Dialog::Password(p)) if p.account == account && !p.verify)
                {
                    self.dialog = None;
                }
                if fresh {
                    self.info(format!("{} is unlocked", self.email(&account)));
                }
            }
            Event::PasswordVerified if dialog_busy => {
                self.dialog = None;
                self.info(format!(
                    "Master password confirmed: huja uses {} without asking until it locks",
                    self.email(&account)
                ));
            }
            Event::PasswordRejected if dialog_busy => {
                if let Some(Dialog::Password(p)) = &mut self.dialog {
                    p.busy = false;
                    p.error = Some("Wrong master password".into());
                }
            }
            Event::Failed { message } => {
                if dialog_busy && let Some(Dialog::Password(p)) = &mut self.dialog {
                    p.busy = false;
                    p.error = Some(message);
                } else if !matches!(&self.dialog, Some(Dialog::SignIn(f)) if f.target == account) {
                    let email = self.email(&account);
                    self.error(format!("{email}: {message}"));
                }
            }
            Event::UnlockNeedsSignIn {
                challenge,
                password,
            } => {
                if let Some(profile) = self.account(&account).map(|a| a.profile.clone()) {
                    let (flow, requests) = SignIn::again(&profile, password, challenge, now);
                    self.dialog = Some(Dialog::SignIn(Box::new(flow)));
                    for request in requests {
                        self.send(request);
                    }
                }
            }
            Event::Locked | Event::LoggedOutByServer => {
                let was = self.account(&account).is_some_and(|a| a.unlocked);
                self.set_unlocked(&account, false);
                if was {
                    self.info(format!("{} is locked", self.email(&account)));
                }
            }
            Event::Removed => {
                let email = self.email(&account);
                self.accounts.retain(|a| a.profile.id != account);
                self.account_row = self.account_row.min(self.accounts.len().saturating_sub(1));
                self.list_stale = true;
                self.info(format!("{email} was removed from this computer"));
            }
            _ => {}
        }
    }

    // ---- Time ----

    /// Sends what waits for time: the listing after accounts changed, the
    /// sign-in's polls. Drops questions whose time ran out.
    pub fn tick(&mut self, now: Instant) {
        let front = self.asks.front().map(|a| a.id);
        self.asks
            .retain(|a| a.deadline + Duration::from_secs(2) > now);
        self.rearm(front, now);
        if self.ssh_wait.as_ref().is_some_and(|w| w.deadline <= now) {
            self.ssh_wait = None;
        }
        if let Some(Dialog::SignIn(flow)) = &mut self.dialog {
            let requests = flow.tick(now);
            for request in requests {
                self.send(request);
            }
        }
        if self.list_stale && !self.pending_list {
            self.list_stale = false;
            self.pending_list = true;
            self.send(Request::List);
        }
    }

    // ---- Keys ----

    pub fn key(&mut self, key: KeyEvent, now: Instant) {
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            self.quit = true;
            return;
        }
        if let Some(ask) = self.asks.front() {
            if now < ask.armed_at {
                return;
            }
            let id = ask.id;
            let allow = match key.code {
                KeyCode::Char('a') => true,
                KeyCode::Char('d') | KeyCode::Esc => false,
                _ => return,
            };
            self.send(Request::Answer { id, allow });
            self.ask_done(id, now);
            self.info(if allow { "Allowed" } else { "Denied" });
            return;
        }
        if self.dialog.is_some() {
            self.dialog_key(key, now);
            return;
        }
        if self.ssh_wait.is_some() {
            self.ssh_wait_key(key);
            return;
        }
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => self.quit = true,
            KeyCode::Tab | KeyCode::BackTab | KeyCode::Left | KeyCode::Right => {
                self.tab = match self.tab {
                    Tab::Accounts => Tab::Settings,
                    Tab::Settings => Tab::Accounts,
                };
            }
            KeyCode::Char('1') => self.tab = Tab::Accounts,
            KeyCode::Char('2') => self.tab = Tab::Settings,
            _ => match self.tab {
                Tab::Accounts => self.accounts_key(key),
                Tab::Settings => self.settings_key(key),
            },
        }
    }

    fn ssh_wait_key(&mut self, key: KeyEvent) {
        let locked: Vec<String> = self.locked().iter().map(|a| a.profile.id.clone()).collect();
        let Some(wait) = &mut self.ssh_wait else {
            return;
        };
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => wait.selected = wait.selected.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => {
                wait.selected = (wait.selected + 1).min(locked.len().saturating_sub(1));
            }
            KeyCode::Enter => {
                if let Some(id) = locked.get(wait.selected) {
                    self.dialog = Some(Dialog::Password(PasswordDialog {
                        account: id.clone(),
                        verify: false,
                        input: secret(),
                        error: None,
                        busy: false,
                    }));
                }
            }
            KeyCode::Esc => {
                let id = wait.id;
                self.ssh_wait = None;
                self.send(Request::Answer { id, allow: false });
            }
            _ => {}
        }
    }

    fn accounts_key(&mut self, key: KeyEvent) {
        let last = self.accounts.len().saturating_sub(1);
        let selected = self
            .accounts
            .get(self.account_row)
            .map(|a| (a.profile.id.clone(), a.profile.email.clone(), a.unlocked));
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => {
                self.account_row = self.account_row.saturating_sub(1)
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.account_row = (self.account_row + 1).min(last)
            }
            KeyCode::Char('n') => self.dialog = Some(Dialog::SignIn(Box::new(SignIn::new()))),
            _ => {
                let Some((id, email, unlocked)) = selected else {
                    return;
                };
                match key.code {
                    KeyCode::Char('u') | KeyCode::Enter => {
                        self.dialog = Some(Dialog::Password(PasswordDialog {
                            account: id,
                            verify: unlocked,
                            input: secret(),
                            error: None,
                            busy: false,
                        }));
                    }
                    KeyCode::Char('l') if unlocked => self.command(&id, Command::Lock),
                    KeyCode::Char('o') => {
                        self.dialog = Some(Dialog::Confirm {
                            text: format!(
                                "Sign out of {email}? It locks and forgets its offline copy: \
                                 the next unlock signs in online."
                            ),
                            action: Confirmed::SignOut(id),
                        });
                    }
                    KeyCode::Char('x') | KeyCode::Delete => {
                        self.dialog = Some(Dialog::Confirm {
                            text: format!("Remove {email} from this computer?"),
                            action: Confirmed::Remove(id),
                        });
                    }
                    _ => {}
                }
            }
        }
    }

    // ---- Settings ----

    /// The SSH keys to list: those the listing has, and those with a
    /// setting of their own (perhaps of a locked account), by name.
    pub fn key_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.keys.keys().cloned().collect();
        for (id, _) in &self.settings.ssh_keys {
            if !self.keys.contains_key(id) {
                ids.push(id.clone());
            }
        }
        ids.sort_by_cached_key(|id| (self.key_name(id).to_lowercase(), id.clone()));
        ids
    }

    /// A key's name, or its item ID while its account is locked.
    pub fn key_name(&self, id: &str) -> String {
        match self.keys.get(id) {
            Some(info) => format!("{} ({})", info.name, info.account),
            None => {
                let (account, item) = id.split_once('/').unwrap_or(("", id));
                format!("{item} ({}, locked)", self.email(account))
            }
        }
    }

    pub fn rows(&self) -> Vec<Row> {
        let mut rows = vec![Row::SshAgent, Row::SshDefault];
        rows.extend(self.key_ids().into_iter().map(Row::Key));
        rows.extend([Row::CliAccess, Row::CliAsk, Row::LockAfter, Row::Forget]);
        rows
    }

    /// A row's label and value.
    pub fn row_text(&self, row: &Row) -> (String, String) {
        let s = &self.settings;
        match row {
            Row::SshAgent => ("Enable SSH agent".into(), on_off(s.ssh_agent).into()),
            Row::SshDefault => (
                "Ask before a key is used".into(),
                mode_label(s.ssh_default).into(),
            ),
            Row::Key(id) => {
                let value = match s.ssh_keys.iter().find(|(k, _)| k == id) {
                    Some((_, (false, _))) => "Off".to_string(),
                    Some((_, (true, mode))) => mode_label(*mode).to_string(),
                    None => format!("Default ({})", mode_label(s.ssh_default)),
                };
                (format!("  {}", self.key_name(id)), value)
            }
            Row::CliAccess => ("Command-line access".into(), on_off(s.cli_access).into()),
            Row::CliAsk => (
                "Ask before huja uses an item".into(),
                mode_label(s.cli_ask).into(),
            ),
            Row::LockAfter => (
                "Lock after no activity for".into(),
                LOCK_AFTER
                    .get(s.lock_after)
                    .copied()
                    .unwrap_or("?")
                    .to_string(),
            ),
            Row::Forget => (
                "Forget first-time SSH approvals".into(),
                "every key asks again".into(),
            ),
        }
    }

    /// The choices for a row, with the current one selected.
    fn choice(&self, row: &Row) -> Option<Choice> {
        let s = &self.settings;
        let on_off = |make: fn(bool) -> Setting, now: bool| {
            (
                vec![
                    ("On".to_string(), make(true)),
                    ("Off".to_string(), make(false)),
                ],
                usize::from(!now),
            )
        };
        let modes = |make: fn(AskMode) -> Setting, now: AskMode| {
            (
                ASK_MODES
                    .iter()
                    .map(|m| (mode_label(*m).to_string(), make(*m)))
                    .collect::<Vec<_>>(),
                ASK_MODES.iter().position(|m| *m == now).unwrap_or(0),
            )
        };
        let (title, (options, selected)) = match row {
            Row::SshAgent => (
                "Enable SSH agent".to_string(),
                on_off(Setting::SshAgent, s.ssh_agent),
            ),
            Row::SshDefault => (
                "Ask before a key is used".to_string(),
                modes(Setting::SshDefault, s.ssh_default),
            ),
            Row::CliAccess => (
                "Command-line access".to_string(),
                on_off(Setting::CliAccess, s.cli_access),
            ),
            Row::CliAsk => (
                "Ask before huja uses an item".to_string(),
                modes(Setting::CliAsk, s.cli_ask),
            ),
            Row::LockAfter => (
                "Lock after no activity for".to_string(),
                (
                    LOCK_AFTER
                        .iter()
                        .enumerate()
                        .map(|(i, label)| (label.to_string(), Setting::LockAfter(i)))
                        .collect(),
                    s.lock_after,
                ),
            ),
            Row::Key(id) => {
                let own = s.ssh_keys.iter().find(|(k, _)| k == id).map(|(_, v)| *v);
                let key = |setting| Setting::SshKey {
                    id: id.clone(),
                    setting,
                };
                let mut options = vec![
                    (
                        format!("Default ({})", mode_label(s.ssh_default)),
                        key(None),
                    ),
                    ("Off".to_string(), key(Some((false, AskMode::FirstTime)))),
                ];
                options.extend(
                    ASK_MODES
                        .iter()
                        .map(|m| (mode_label(*m).to_string(), key(Some((true, *m))))),
                );
                let selected = match own {
                    None => 0,
                    Some((false, _)) => 1,
                    Some((true, mode)) => {
                        2 + ASK_MODES.iter().position(|m| *m == mode).unwrap_or(0)
                    }
                };
                (self.key_name(id), (options, selected))
            }
            Row::Forget => return None,
        };
        Some(Choice {
            title,
            options,
            selected,
        })
    }

    fn settings_key(&mut self, key: KeyEvent) {
        let rows = self.rows();
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => {
                self.setting_row = self.setting_row.saturating_sub(1)
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.setting_row = (self.setting_row + 1).min(rows.len() - 1);
            }
            KeyCode::Enter | KeyCode::Char(' ') => match rows.get(self.setting_row) {
                Some(Row::Forget) => {
                    self.send(Request::ForgetSshApprovals);
                    self.info("Every \"first time\" SSH key asks again");
                }
                Some(row) => {
                    if let Some(choice) = self.choice(row) {
                        self.dialog = Some(Dialog::Choice(choice));
                    }
                }
                None => {}
            },
            _ => {}
        }
    }

    fn change_setting(&mut self, setting: Setting) {
        self.pending_setting = true;
        self.info("Saving…");
        self.send(Request::ChangeSetting(setting));
    }

    // ---- Dialogs ----

    fn dialog_key(&mut self, key: KeyEvent, now: Instant) {
        let Some(dialog) = self.dialog.take() else {
            return;
        };
        self.dialog = match dialog {
            Dialog::Password(p) => self.password_key(p, key),
            Dialog::Confirm { text, action } => match key.code {
                KeyCode::Char('y') => {
                    match action {
                        Confirmed::SignOut(id) => self.command(&id, Command::LogOut),
                        Confirmed::Remove(id) => self.command(&id, Command::Remove),
                        Confirmed::Setting(setting) => self.change_setting(setting),
                    }
                    None
                }
                KeyCode::Char('n') | KeyCode::Esc => None,
                _ => Some(Dialog::Confirm { text, action }),
            },
            Dialog::Choice(mut choice) => match key.code {
                KeyCode::Up | KeyCode::Char('k') => {
                    choice.selected = choice.selected.saturating_sub(1);
                    Some(Dialog::Choice(choice))
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    choice.selected = (choice.selected + 1).min(choice.options.len() - 1);
                    Some(Dialog::Choice(choice))
                }
                KeyCode::Enter | KeyCode::Char(' ') => {
                    let (_, setting) = choice.options.swap_remove(choice.selected);
                    if setting == Setting::CliAccess(false) && self.settings.cli_access {
                        Some(Dialog::Confirm {
                            text: "Turn command-line access off? huja, this screen included, \
                                   cannot turn it on again; only Hushjar's window can."
                                .into(),
                            action: Confirmed::Setting(setting),
                        })
                    } else {
                        self.change_setting(setting);
                        None
                    }
                }
                KeyCode::Esc => None,
                _ => Some(Dialog::Choice(choice)),
            },
            Dialog::SignIn(mut flow) => {
                let (requests, outcome) = flow.key(key, now);
                for request in requests {
                    self.send(request);
                }
                match outcome {
                    Outcome::Going => Some(Dialog::SignIn(flow)),
                    Outcome::Done(profile) => {
                        self.upsert(*profile, true);
                        None
                    }
                    Outcome::Cancelled => None,
                }
            }
        };
    }

    fn password_key(&mut self, mut p: PasswordDialog, key: KeyEvent) -> Option<Dialog> {
        match key.code {
            KeyCode::Esc => return None,
            KeyCode::Enter if !p.busy && !p.input.is_empty() => {
                let password = std::mem::replace(&mut p.input, secret());
                let command = if p.verify {
                    Command::VerifyPassword { password }
                } else {
                    Command::Unlock { password }
                };
                p.busy = true;
                p.error = None;
                self.command(&p.account.clone(), command);
            }
            _ if !p.busy => edit_text(&mut p.input, key),
            _ => {}
        }
        Some(Dialog::Password(p))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crossterm::event::KeyEventKind;
    use hushjar_core::api::{Server, TwoFactorChallenge, TwoFactorProvider};
    use hushjar_core::vault::Vault;
    use hushjar_daemon::daemon::ItemSummary;
    use hushjar_daemon::worker::Second;

    use crate::configure::sign_in::Step;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent {
            code,
            modifiers: KeyModifiers::NONE,
            kind: KeyEventKind::Press,
            state: crossterm::event::KeyEventState::NONE,
        }
    }

    fn typed(app: &mut App, text: &str, now: Instant) {
        for c in text.chars() {
            app.key(key(KeyCode::Char(c)), now);
        }
    }

    pub(crate) fn profile(id: &str, email: &str) -> Profile {
        Profile {
            id: id.into(),
            email: email.into(),
            server: Server::parse("vault.example.invalid").unwrap(),
            kdf: hushjar_core::crypto::Kdf::Pbkdf2 {
                iterations: 600_000,
            },
            user_id: "u".into(),
            encrypted_user_key: "2.x|y|z".into(),
            encrypted_private_key: None,
            device: hushjar_core::api::Device::new(),
            tint: [1, 2, 3],
        }
    }

    pub(crate) fn app() -> App {
        let accounts = vec![
            AccountInfo {
                profile: profile("a1", "sam@example.invalid"),
                unlocked: false,
                asks: false,
            },
            AccountInfo {
                profile: profile("a2", "kim@example.invalid"),
                unlocked: true,
                asks: false,
            },
        ];
        App::new(accounts, Current::read(&serde_json::Value::Null))
    }

    fn sent(app: &mut App) -> Vec<Request> {
        app.take_effects()
            .into_iter()
            .filter_map(|e| match e {
                Effect::Send(r) => Some(r),
                Effect::ReloadSettings => None,
            })
            .collect()
    }

    #[test]
    fn it_subscribes_as_an_approver_and_lists_keys() {
        let mut app = app();
        let now = Instant::now();
        app.tick(now);
        let requests = sent(&mut app);
        assert!(matches!(requests[0], Request::SubscribeApprover));
        assert!(matches!(requests[1], Request::List));
        app.message(
            Message::Items {
                items: vec![ItemSummary {
                    account: "a2".into(),
                    id: "k1".into(),
                    kind: ItemKind::SshKey,
                    name: "Deploy key".into(),
                    user: String::new(),
                    folder: String::new(),
                    uris: Vec::new(),
                    has_totp: false,
                    favorite: false,
                    archived: false,
                    deleted: false,
                    organization: None,
                    collections: Vec::new(),
                }],
                folders: Vec::new(),
                organizations: Vec::new(),
                collections: Vec::new(),
                aliases: Vec::new(),
            },
            now,
        );
        assert_eq!(app.rows()[2], Row::Key("a2/k1".into()));
        assert_eq!(
            app.row_text(&app.rows()[2]),
            (
                "  Deploy key (kim@example.invalid)".into(),
                "Default (First time)".into()
            )
        );
        // An unlock elsewhere lists again, once.
        app.message(
            Message::Event {
                account: "a1".into(),
                event: Event::Unlocked {
                    vault: Vault::default(),
                    synced_at: None,
                },
            },
            now,
        );
        assert!(app.accounts[0].unlocked);
        app.tick(now);
        app.tick(now);
        let requests = sent(&mut app);
        assert_eq!(requests.len(), 1);
        assert!(matches!(requests[0], Request::List));
    }

    #[test]
    fn questions_need_a_deliberate_key() {
        let mut app = app();
        let now = Instant::now();
        app.take_effects();
        app.message(
            Message::Ask {
                id: 4,
                text: "ssh wants a key".into(),
                details: String::new(),
            },
            now,
        );
        // Too soon, and Enter never answers.
        app.key(key(KeyCode::Char('a')), now);
        app.key(key(KeyCode::Enter), now + ARMING);
        assert!(sent(&mut app).is_empty());
        assert_eq!(app.asks.len(), 1);
        app.key(key(KeyCode::Char('a')), now + ARMING);
        assert!(matches!(
            sent(&mut app).as_slice(),
            [Request::Answer { id: 4, allow: true }]
        ));
        assert!(app.asks.is_empty());

        // A second question coming to the front is armed afresh.
        app.message(
            Message::Ask {
                id: 5,
                text: "one".into(),
                details: String::new(),
            },
            now,
        );
        app.message(
            Message::Ask {
                id: 6,
                text: "two".into(),
                details: String::new(),
            },
            now,
        );
        let later = now + Duration::from_secs(5);
        app.key(key(KeyCode::Char('d')), later);
        app.key(key(KeyCode::Char('d')), later);
        assert!(matches!(
            sent(&mut app).as_slice(),
            [Request::Answer {
                id: 5,
                allow: false
            }]
        ));
        // Answered elsewhere.
        app.message(Message::AskDone { id: 6 }, later);
        assert!(app.asks.is_empty());
    }

    #[test]
    fn unlocking_takes_the_password_and_releases_ssh() {
        let mut app = app();
        let now = Instant::now();
        app.take_effects();
        app.message(Message::SshUnlock { id: 9 }, now);
        // The only locked account is offered.
        app.key(key(KeyCode::Enter), now);
        assert!(matches!(&app.dialog, Some(Dialog::Password(p)) if p.account == "a1" && !p.verify));
        typed(&mut app, "wrong", now);
        app.key(key(KeyCode::Enter), now);
        let requests = sent(&mut app);
        assert!(matches!(
            &requests[..],
            [Request::Account { account, command: Command::Unlock { password } }]
                if account == "a1" && password.as_str() == "wrong"
        ));
        app.message(
            Message::Event {
                account: "a1".into(),
                event: Event::PasswordRejected,
            },
            now,
        );
        assert!(matches!(&app.dialog, Some(Dialog::Password(p))
            if p.error.as_deref() == Some("Wrong master password") && p.input.is_empty()));
        typed(&mut app, "right", now);
        app.key(key(KeyCode::Enter), now);
        app.message(
            Message::Event {
                account: "a1".into(),
                event: Event::Unlocked {
                    vault: Vault::default(),
                    synced_at: None,
                },
            },
            now,
        );
        assert!(app.dialog.is_none());
        // The daemon answers the SSH request once keys are offered.
        app.message(Message::AskDone { id: 9 }, now);
        assert!(app.ssh_wait.is_none());

        // Esc on the SSH request refuses it.
        app.message(Message::SshUnlock { id: 10 }, now);
        sent(&mut app);
        app.key(key(KeyCode::Esc), now);
        assert!(matches!(
            sent(&mut app).as_slice(),
            [Request::Answer {
                id: 10,
                allow: false
            }]
        ));
    }

    #[test]
    fn settings_are_chosen_from_lists() {
        let mut app = app();
        let now = Instant::now();
        app.take_effects();
        app.key(key(KeyCode::Tab), now);
        assert_eq!(app.tab, Tab::Settings);
        // "Ask before a key is used": First time → Every time.
        app.key(key(KeyCode::Down), now);
        app.key(key(KeyCode::Enter), now);
        assert!(matches!(&app.dialog, Some(Dialog::Choice(c)) if c.selected == 1));
        app.key(key(KeyCode::Down), now);
        app.key(key(KeyCode::Enter), now);
        assert!(matches!(
            sent(&mut app).as_slice(),
            [Request::ChangeSetting(Setting::SshDefault(
                AskMode::EveryTime
            ))]
        ));
        // A refusal is shown, not fatal.
        app.message(
            Message::Denied {
                message: "this setting needs your OK".into(),
            },
            now,
        );
        assert!(app.note.as_ref().is_some_and(|n| n.error));
        assert!(!app.quit);

        // Turning command-line access off asks first.
        let row = app
            .rows()
            .iter()
            .position(|r| *r == Row::CliAccess)
            .unwrap();
        app.setting_row = row;
        app.key(key(KeyCode::Enter), now);
        app.key(key(KeyCode::Down), now);
        app.key(key(KeyCode::Enter), now);
        assert!(matches!(&app.dialog, Some(Dialog::Confirm { .. })));
        assert!(sent(&mut app).is_empty());
        app.key(key(KeyCode::Char('y')), now);
        assert!(matches!(
            sent(&mut app).as_slice(),
            [Request::ChangeSetting(Setting::CliAccess(false))]
        ));
        app.message(Message::SettingsChanged, now);
        assert!(matches!(
            app.take_effects().as_slice(),
            [Effect::ReloadSettings]
        ));
        assert_eq!(app.note.as_ref().map(|n| n.text.as_str()), Some("Saved"));
    }

    #[test]
    fn sign_out_and_remove_ask_first() {
        let mut app = app();
        let now = Instant::now();
        app.take_effects();
        app.key(key(KeyCode::Char('x')), now);
        app.key(key(KeyCode::Char('n')), now);
        assert!(app.dialog.is_none());
        app.key(key(KeyCode::Char('o')), now);
        app.key(key(KeyCode::Char('y')), now);
        assert!(matches!(
            sent(&mut app).as_slice(),
            [Request::Account { account, command: Command::LogOut }] if account == "a1"
        ));
        app.key(key(KeyCode::Down), now);
        app.key(key(KeyCode::Char('x')), now);
        app.key(key(KeyCode::Char('y')), now);
        assert!(matches!(
            sent(&mut app).as_slice(),
            [Request::Account { account, command: Command::Remove }] if account == "a2"
        ));
        app.message(
            Message::Event {
                account: "a2".into(),
                event: Event::Removed,
            },
            now,
        );
        assert_eq!(app.accounts.len(), 1);
        assert_eq!(app.account_row, 0);
    }

    fn challenge(providers: Vec<TwoFactorProvider>) -> Box<TwoFactorChallenge> {
        let details: serde_json::Map<String, serde_json::Value> = providers
            .iter()
            .map(|p| (p.code().to_string(), serde_json::Value::Null))
            .collect();
        Box::new(
            TwoFactorChallenge::from_response(
                &serde_json::json!({ "TwoFactorProviders2": details }),
            )
            .unwrap(),
        )
    }

    #[test]
    fn signing_in_walks_through_two_step_login() {
        let mut app = app();
        let now = Instant::now();
        app.take_effects();
        app.key(key(KeyCode::Char('n')), now);
        typed(&mut app, "vault.example.invalid", now);
        app.key(key(KeyCode::Tab), now);
        typed(&mut app, "new@example.invalid", now);
        app.key(key(KeyCode::Tab), now);
        typed(&mut app, "master", now);
        app.key(key(KeyCode::Enter), now);
        let requests = sent(&mut app);
        assert!(matches!(requests[0], Request::NewSignIn));
        assert!(matches!(
            &requests[1],
            Request::Account { account, command: Command::SignIn(r) }
                if account.is_empty() && r.email == "new@example.invalid"
                    && r.password.as_str() == "master" && r.second.is_none()
        ));
        let event = |app: &mut App, event| {
            app.message(
                Message::Event {
                    account: String::new(),
                    event,
                },
                now,
            )
        };
        event(
            &mut app,
            Event::TwoFactorRequired {
                challenge: challenge(vec![
                    TwoFactorProvider::Authenticator,
                    TwoFactorProvider::Email,
                ]),
            },
        );
        let Some(Dialog::SignIn(flow)) = &app.dialog else {
            panic!("the sign-in closed");
        };
        assert!(matches!(&flow.step, Step::Method { methods, selected: 0 } if methods.len() == 2));
        app.key(key(KeyCode::Enter), now);
        typed(&mut app, "123 456", now);
        app.key(key(KeyCode::Enter), now);
        assert!(matches!(
            sent(&mut app).as_slice(),
            [Request::Account { command: Command::SignIn(r), .. }]
                if matches!(&r.second, Some(Second::Code(TwoFactorProvider::Authenticator, code, false)) if code == "123456")
        ));
        // A wrong code asks again.
        event(
            &mut app,
            Event::Failed {
                message: "Invalid TOTP code".into(),
            },
        );
        let Some(Dialog::SignIn(flow)) = &app.dialog else {
            panic!("the sign-in closed");
        };
        assert!(matches!(flow.step, Step::Code(_)));
        assert_eq!(flow.error.as_deref(), Some("Invalid TOTP code"));
        typed(&mut app, "654321", now);
        app.key(key(KeyCode::Enter), now);
        sent(&mut app);
        // Then a new device code.
        event(&mut app, Event::NewDeviceRequired);
        typed(&mut app, "777777", now);
        app.key(key(KeyCode::Enter), now);
        assert!(matches!(
            sent(&mut app).as_slice(),
            [Request::Account { command: Command::SignIn(r), .. }]
                if r.new_device_code.as_deref() == Some("777777")
        ));
        let mut added = profile("a3", "new@example.invalid");
        added.server = Server::parse("vault.example.invalid").unwrap();
        event(
            &mut app,
            Event::SignedIn {
                profile: Box::new(added),
                vault: Vault::default(),
                synced_at: None,
            },
        );
        assert!(app.dialog.is_none());
        assert_eq!(app.accounts.len(), 3);
        assert!(app.accounts[2].unlocked);
    }

    #[test]
    fn email_codes_are_sent_first() {
        let mut app = app();
        let now = Instant::now();
        app.key(key(KeyCode::Char('n')), now);
        typed(&mut app, "vault.example.invalid", now);
        app.key(key(KeyCode::Tab), now);
        typed(&mut app, "new@example.invalid", now);
        app.key(key(KeyCode::Tab), now);
        typed(&mut app, "master", now);
        app.key(key(KeyCode::Enter), now);
        app.take_effects();
        app.message(
            Message::Event {
                account: String::new(),
                event: Event::TwoFactorRequired {
                    challenge: challenge(vec![TwoFactorProvider::Email]),
                },
            },
            now,
        );
        assert!(matches!(
            sent(&mut app).as_slice(),
            [Request::Account {
                command: Command::SendEmailCode { .. },
                ..
            }]
        ));
        app.message(
            Message::Event {
                account: String::new(),
                event: Event::EmailSent,
            },
            now,
        );
        let Some(Dialog::SignIn(flow)) = &app.dialog else {
            panic!("the sign-in closed");
        };
        assert!(matches!(flow.step, Step::Code(_)));
    }

    #[test]
    fn approval_from_another_device_polls() {
        let mut app = app();
        let now = Instant::now();
        app.key(key(KeyCode::Char('n')), now);
        typed(&mut app, "vault.example.invalid", now);
        app.key(key(KeyCode::Tab), now);
        typed(&mut app, "new@example.invalid", now);
        app.key(key(KeyCode::Tab), now);
        app.key(key(KeyCode::Tab), now);
        app.key(key(KeyCode::Char(' ')), now);
        app.key(key(KeyCode::Enter), now);
        let requests = sent(&mut app);
        assert!(matches!(
            requests.last(),
            Some(Request::Account {
                command: Command::StartDeviceLogin { .. },
                ..
            })
        ));
        app.message(
            Message::Event {
                account: String::new(),
                event: Event::DeviceLoginStarted {
                    phrase: "alpha-bravo".into(),
                },
            },
            now,
        );
        app.tick(now + Duration::from_secs(1));
        assert!(!sent(&mut app).iter().any(|r| matches!(
            r,
            Request::Account {
                command: Command::PollDeviceLogin,
                ..
            }
        )));
        app.tick(now + Duration::from_secs(4));
        assert!(sent(&mut app).iter().any(|r| matches!(
            r,
            Request::Account {
                command: Command::PollDeviceLogin,
                ..
            }
        )));
        // Esc withdraws the request.
        app.key(key(KeyCode::Esc), now);
        assert!(matches!(
            sent(&mut app).as_slice(),
            [Request::Account {
                command: Command::CancelDeviceLogin,
                ..
            }]
        ));
        assert!(app.dialog.is_none());
    }

    #[test]
    fn a_logged_out_account_goes_on_signing_in() {
        let mut app = app();
        let now = Instant::now();
        app.take_effects();
        app.key(key(KeyCode::Char('u')), now);
        typed(&mut app, "master", now);
        app.key(key(KeyCode::Enter), now);
        sent(&mut app);
        app.message(
            Message::Event {
                account: "a1".into(),
                event: Event::UnlockNeedsSignIn {
                    challenge: Some(challenge(vec![TwoFactorProvider::Authenticator])),
                    password: Zeroizing::new("master".into()),
                },
            },
            now,
        );
        let Some(Dialog::SignIn(flow)) = &app.dialog else {
            panic!("no sign-in");
        };
        assert_eq!(flow.target, "a1");
        assert!(matches!(flow.step, Step::Code(_)));
        typed(&mut app, "123456", now);
        app.key(key(KeyCode::Enter), now);
        assert!(matches!(
            sent(&mut app).as_slice(),
            [Request::Account { account, command: Command::SignIn(r) }]
                if account == "a1" && r.password.as_str() == "master"
        ));
    }

    #[test]
    fn quits_on_q_and_ctrl_c() {
        let mut app = app();
        let now = Instant::now();
        app.key(
            KeyEvent {
                modifiers: KeyModifiers::CONTROL,
                ..key(KeyCode::Char('c'))
            },
            now,
        );
        assert!(app.quit);
        let mut app = super::tests::app();
        app.key(key(KeyCode::Char('q')), now);
        assert!(app.quit);
    }
}
