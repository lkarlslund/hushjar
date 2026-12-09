//! The daemon core: the accounts and their workers, the connected clients,
//! and which client hears about which event.
//!
//! One dispatcher thread owns all of it; clients and workers talk to it
//! over one channel, so there are no locks. Clients in the same process
//! get the messages as they are; the socket server (a later layer) turns
//! them into frames.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hushjar_core::api::TwoFactorProvider;
use hushjar_core::policy::Policies;
use hushjar_core::store::{Profile, Store};
use hushjar_core::vault::{Item, ItemKind, Vault};
use hushjar_core::webauthn::Cancel;
use serde::{Deserialize, Serialize};

use crate::ssh::{self, Bridge, Prompt, Status as SshStatus};
use crate::worker::{Command, Event, Origin, Second, Worker};

/// The daemon's number for a connected client.
pub type ClientId = u64;

/// What a client asks of the daemon.
#[derive(Serialize, Deserialize)]
pub enum Request {
    /// A command for an account's worker. The empty account is this
    /// client's sign-in worker, for adding an account.
    Account { account: String, command: Command },
    /// Starts a fresh sign-in worker for this client, replacing any it had.
    NewSignIn,
    /// Stops waiting for the security key in this client's sign-in.
    CancelSecurityKey,
    /// Asks for every account's state and all changes from now on, vaults
    /// included: what the app needs. Without it a client hears only the
    /// answers to its own commands, and those without vaults.
    Subscribe,
    /// Asks the subscribed app to bring its window up (a second launch of
    /// the app does this, then quits).
    Show,
    /// Lists the items of the unlocked accounts, without their secrets.
    /// Answered with [`Message::Items`] or [`Message::Denied`].
    List,
    /// Asks for one item. Answered with [`Message::Item`] or
    /// [`Message::Denied`].
    Get { account: String, id: String },
    /// The settings file changed: the SSH agent's switch, default and
    /// per-key settings are read again.
    ReloadSettings,
    /// Every "ask the first time" SSH key asks again.
    ForgetSshApprovals,
    /// The user's answer to [`Message::SshPrompt`].
    AnswerSshPrompt { id: u64, allow: bool },
    /// Stops the daemon. Its accounts go with it, locked.
    Shutdown,
}

/// An account as the welcome shows it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccountInfo {
    pub profile: Profile,
    pub unlocked: bool,
}

/// What `huja list` shows of an item: no secrets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemSummary {
    /// The account's local ID.
    pub account: String,
    pub id: String,
    pub kind: ItemKind,
    pub name: String,
    pub user: String,
    /// The folder's name ("a/b" when nested), empty for none.
    pub folder: String,
    pub uris: Vec<String>,
    pub has_totp: bool,
}

/// A folder of an unlocked account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderSummary {
    pub account: String,
    pub id: String,
    /// "a/b" when nested.
    pub name: String,
}

impl ItemSummary {
    fn new(account: &str, vault: &Vault, item: &Item) -> Self {
        let folder = item
            .folder_id
            .as_deref()
            .and_then(|id| vault.folders.iter().find(|f| f.id == id))
            .map(|f| f.name.clone())
            .unwrap_or_default();
        ItemSummary {
            account: account.to_string(),
            id: item.id.clone(),
            kind: item.kind,
            name: item.name.clone(),
            user: item.login.username.clone(),
            folder,
            uris: item.login.uris.iter().map(|u| u.uri.clone()).collect(),
            has_totp: !item.login.totp.is_empty(),
        }
    }
}

/// What the daemon tells a client. Most messages are events, so boxing
/// them would only add an allocation each.
#[allow(clippy::large_enum_variant)]
#[derive(Serialize, Deserialize)]
pub enum Message {
    /// The first message on every connection: the accounts there are, in
    /// order. For a subscriber their state follows as replayed
    /// [`Message::Event`]s.
    Welcome {
        accounts: Vec<AccountInfo>,
        /// Whether an app (a subscriber) is connected already.
        app_running: bool,
    },
    /// Bring the window up ([`Request::Show`]).
    Show,
    /// Something happened to an account (the empty account is this
    /// client's sign-in worker).
    Event { account: String, event: Event },
    /// Another client added an account. Its state follows as events.
    AccountAdded { profile: Box<Profile> },
    /// The answer to [`Request::List`]: the items and folders of the
    /// unlocked accounts.
    Items {
        items: Vec<ItemSummary>,
        folders: Vec<FolderSummary>,
    },
    /// The answer to [`Request::Get`].
    Item { account: String, item: Box<Item> },
    /// A request this client may not make, or that cannot be answered now.
    Denied { message: String },
    /// The SSH agent's state, sent to subscribers when it changes.
    SshStatus(SshStatus),
    /// A program wants to use an SSH key: ask the user and answer with
    /// [`Request::AnswerSshPrompt`].
    SshPrompt {
        id: u64,
        text: String,
        details: String,
    },
    /// The prompt was answered (perhaps by another app) or timed out.
    SshPromptDone { id: u64 },
    /// The daemon is stopping.
    Closing,
}

/// What the dispatcher hears.
enum Input {
    Connect {
        client: ClientId,
        outbox: Sender<Message>,
    },
    Disconnect {
        client: ClientId,
    },
    Request {
        client: ClientId,
        request: Request,
    },
    Worker {
        worker: u64,
        origin: Origin,
        event: Event,
    },
    /// The SSH agent needs an approval.
    Prompt(Prompt),
}

/// What the daemon remembers about an account, to bring new clients up to
/// date. It is learnt from the events that pass through.
#[derive(Default)]
struct Known {
    vault: Option<Vault>,
    synced_at: Option<u64>,
    needs_sign_in: Option<Vec<TwoFactorProvider>>,
    policies: Option<Policies>,
    live_problem: Option<String>,
    pin: Option<Event>,
}

impl Known {
    fn learn(&mut self, event: &Event) {
        match event {
            Event::Unlocked { vault, synced_at } | Event::Synced { vault, synced_at } => {
                if self.vault.is_some() {
                    self.needs_sign_in = None;
                }
                self.vault = Some(vault.clone());
                self.synced_at = synced_at.or(self.synced_at);
            }
            Event::SignedIn {
                vault, synced_at, ..
            } => {
                self.vault = Some(vault.clone());
                self.synced_at = synced_at.or(self.synced_at);
                self.needs_sign_in = None;
            }
            Event::Saved { vault, .. }
            | Event::Changed { vault, .. }
            | Event::Imported { vault, .. }
            | Event::SendSaved { vault, .. }
            | Event::ItemActionDone { vault, .. }
            | Event::Refreshed { vault } => self.vault = Some(vault.clone()),
            Event::NeedsSignIn { two_factor } => self.needs_sign_in = Some(two_factor.clone()),
            Event::Locked | Event::LoggedOutByServer => {
                self.vault = None;
                self.live_problem = None;
            }
            Event::Policies(policies) => self.policies = Some((**policies).clone()),
            Event::LiveStatus { problem } => self.live_problem = problem.clone(),
            Event::PinState { .. } => self.pin = Some(event.clone()),
            _ => {}
        }
    }

    /// The events that bring a client that knows only the profile up to date.
    fn replay(&self) -> Vec<Event> {
        let mut events = Vec::new();
        events.extend(self.pin.clone());
        if let Some(policies) = &self.policies {
            events.push(Event::Policies(Box::new(policies.clone())));
        }
        if let Some(vault) = &self.vault {
            events.push(Event::Unlocked {
                vault: vault.clone(),
                synced_at: self.synced_at,
            });
        }
        if let Some(two_factor) = &self.needs_sign_in {
            events.push(Event::NeedsSignIn {
                two_factor: two_factor.clone(),
            });
        }
        if let Some(problem) = &self.live_problem {
            events.push(Event::LiveStatus {
                problem: Some(problem.clone()),
            });
        }
        events
    }
}

struct AccountEntry {
    profile: Profile,
    worker: Worker,
    worker_id: u64,
    known: Known,
}

/// Who an event goes to.
#[derive(Debug, PartialEq, Eq)]
enum Route {
    /// Every client.
    All,
    /// Only the client whose command caused it.
    Origin,
    /// The client whose command caused it as it is; the others get
    /// [`Event::Refreshed`] with the new vault.
    OriginElseRefresh,
}

/// Answers to one client's question stay with that client; changes to the
/// vault reach everyone.
fn route(event: &Event) -> Route {
    match event {
        Event::Unlocked { .. }
        | Event::Synced { .. }
        | Event::NeedsSignIn { .. }
        | Event::Locked
        | Event::Removed
        | Event::LoggedOutByServer
        | Event::Policies(_)
        | Event::LoginRequest { .. }
        | Event::LiveStatus { .. }
        | Event::PinState { .. }
        | Event::Refreshed { .. } => Route::All,
        Event::SignedIn { .. }
        | Event::Saved { .. }
        | Event::Changed { .. }
        | Event::Imported { .. }
        | Event::SendSaved { .. }
        | Event::ItemActionDone { .. } => Route::OriginElseRefresh,
        Event::TwoFactorRequired { .. }
        | Event::EmailSent
        | Event::Failed { .. }
        | Event::SaveUncertain { .. }
        | Event::NewDeviceRequired
        | Event::UnlockNeedsSignIn { .. }
        | Event::DeviceLoginStarted { .. }
        | Event::DeviceLoginWaiting
        | Event::DeviceLoginEnded { .. }
        | Event::LoginRequests { .. }
        | Event::LoginRequestAnswered { .. }
        | Event::UserKey(_)
        | Event::AccountFingerprint { .. }
        | Event::PasswordVerified
        | Event::PasswordRejected
        | Event::Exported { .. }
        | Event::ImportParsed { .. }
        | Event::ImportPasswordNeeded { .. }
        | Event::TransferFailed { .. }
        | Event::ItemActionFailed { .. }
        | Event::AttachmentWritten { .. } => Route::Origin,
    }
}

fn vault_of(event: &Event) -> Option<&Vault> {
    match event {
        Event::SignedIn { vault, .. }
        | Event::Saved { vault, .. }
        | Event::Changed { vault, .. }
        | Event::Imported { vault, .. }
        | Event::SendSaved { vault, .. }
        | Event::ItemActionDone { vault, .. }
        | Event::Refreshed { vault } => Some(vault),
        _ => None,
    }
}

/// The event with its vault left out, for clients that did not subscribe.
fn without_vault(event: Event) -> Event {
    let empty = Vault::default;
    match event {
        Event::Unlocked { synced_at, .. } => Event::Unlocked {
            vault: empty(),
            synced_at,
        },
        Event::Synced { synced_at, .. } => Event::Synced {
            vault: empty(),
            synced_at,
        },
        Event::SignedIn {
            profile, synced_at, ..
        } => Event::SignedIn {
            profile,
            vault: empty(),
            synced_at,
        },
        Event::Saved { item, .. } => Event::Saved {
            item,
            vault: empty(),
        },
        Event::Changed { message, .. } => Event::Changed {
            vault: empty(),
            message,
        },
        Event::Imported { summary, .. } => Event::Imported {
            summary,
            vault: empty(),
        },
        Event::SendSaved { send, link, .. } => Event::SendSaved {
            send,
            vault: empty(),
            link,
        },
        Event::ItemActionDone { message, .. } => Event::ItemActionDone {
            vault: empty(),
            message,
        },
        Event::Refreshed { .. } => Event::Refreshed { vault: empty() },
        other => other,
    }
}

/// Whether the user lets the command line read the vault (on by default).
fn command_line_allowed(store: &Store) -> bool {
    store
        .read_settings()
        .get("prefs")
        .and_then(|p| p.get("cli_access"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(true)
}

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
const DEFAULT_LOCK_AFTER: usize = 2;

/// How long the accounts may go unused before the daemon locks them, when
/// no app is connected to do it.
fn idle_limit(store: &Store) -> Option<Duration> {
    let index = store
        .read_settings()
        .get("prefs")
        .and_then(|p| p.get("lock_after"))
        .and_then(serde_json::Value::as_u64)
        .map_or(DEFAULT_LOCK_AFTER, |i| i as usize);
    LOCK_AFTER_SECONDS
        .get(index)
        .copied()
        .unwrap_or(LOCK_AFTER_SECONDS[DEFAULT_LOCK_AFTER])
        .map(Duration::from_secs)
}

const CLI_OFF: &str = "Command-line access is turned off in Hushjar's settings";

struct Dispatcher {
    store: Arc<Store>,
    input: Sender<Input>,
    next_worker: u64,
    accounts: Vec<AccountEntry>,
    clients: HashMap<ClientId, Sender<Message>>,
    /// Each client's sign-in worker and its number.
    sign_ins: HashMap<ClientId, (u64, Worker)>,
    /// Clients that asked for everything ([`Request::Subscribe`]).
    subscribers: HashSet<ClientId>,
    /// The security key wait of each client's sign-in.
    key_cancels: HashMap<ClientId, Cancel>,
    /// When a client last asked for something, for the idle lock.
    last_use: Instant,
    ssh: ssh::Host,
    ssh_status: SshStatus,
    /// SSH approvals waiting for the app's answer.
    prompts: HashMap<u64, Prompt>,
    next_prompt: u64,
    /// How many apps are subscribed, for [`Daemon::app_running`].
    apps: Arc<AtomicUsize>,
}

impl Dispatcher {
    fn spawn_worker(&mut self, profile: Option<Profile>) -> (u64, Worker) {
        let id = self.next_worker;
        self.next_worker += 1;
        let input = self.input.clone();
        let worker = Worker::spawn(self.store.clone(), profile, move |_, origin, event| {
            let _ = input.send(Input::Worker {
                worker: id,
                origin,
                event,
            });
        });
        (id, worker)
    }

    /// Sends an event, without vaults to clients that did not subscribe.
    fn send_event(&mut self, client: ClientId, account: &str, event: Event) {
        let event = if self.subscribers.contains(&client) {
            event
        } else {
            without_vault(event)
        };
        self.send(
            client,
            Message::Event {
                account: account.to_string(),
                event,
            },
        );
    }

    fn send(&mut self, client: ClientId, message: Message) {
        if let Some(outbox) = self.clients.get(&client)
            && outbox.send(message).is_err()
        {
            self.disconnect(client);
        }
    }

    fn disconnect(&mut self, client: ClientId) {
        self.clients.remove(&client);
        self.sign_ins.remove(&client);
        self.subscribers.remove(&client);
        self.apps.store(self.subscribers.len(), Ordering::SeqCst);
        self.key_cancels.remove(&client);
        // Nobody is left to answer.
        if self.subscribers.is_empty() {
            for (_, prompt) in self.prompts.drain() {
                prompt.answer(false);
            }
        }
    }

    fn tell_subscribers(&mut self, message: impl Fn() -> Message) {
        let subscribers: Vec<ClientId> = self.subscribers.iter().copied().collect();
        for subscriber in subscribers {
            self.send(subscriber, message());
        }
    }

    /// Offers the SSH keys of the unlocked vaults and tells the apps when
    /// the agent's state changed.
    fn offer_ssh_keys(&mut self) {
        self.ssh.offer(
            self.accounts
                .iter()
                .filter_map(|a| Some((a.profile.id.as_str(), a.known.vault.as_ref()?))),
        );
        let status = self.ssh.status();
        if status != self.ssh_status {
            self.ssh_status = status.clone();
            self.tell_subscribers(|| Message::SshStatus(status.clone()));
        }
    }

    /// An SSH key needs an approval: the apps ask the user. Without an app
    /// there is nobody to ask, and the request is refused.
    fn prompt(&mut self, prompt: Prompt) {
        if self.subscribers.is_empty() {
            prompt.answer(false);
            return;
        }
        let id = self.next_prompt;
        self.next_prompt += 1;
        let (text, details) = (prompt.text.clone(), prompt.details.clone());
        self.prompts.insert(id, prompt);
        self.tell_subscribers(|| Message::SshPrompt {
            id,
            text: text.clone(),
            details: details.clone(),
        });
    }

    fn answer_prompt(&mut self, id: u64, allow: bool) {
        if let Some(prompt) = self.prompts.remove(&id) {
            prompt.answer(allow);
            self.tell_subscribers(|| Message::SshPromptDone { id });
        }
    }

    /// Prompts whose time ran out (the agent has refused them by then).
    fn expire_prompts(&mut self) {
        let now = Instant::now();
        let expired: Vec<u64> = self
            .prompts
            .iter()
            .filter(|(_, p)| p.deadline <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            self.answer_prompt(id, false);
        }
    }

    /// Sends a client an account's profile, or the welcome, then the
    /// events that bring it up to date.
    fn introduce(&mut self, client: ClientId, account: usize) {
        let entry = &self.accounts[account];
        let id = entry.profile.id.clone();
        for event in entry.known.replay() {
            self.send_event(client, &id, event);
        }
    }

    fn connect(&mut self, client: ClientId, outbox: Sender<Message>) {
        self.clients.insert(client, outbox);
        let accounts = self
            .accounts
            .iter()
            .map(|a| AccountInfo {
                profile: a.profile.clone(),
                unlocked: a.known.vault.is_some(),
            })
            .collect();
        let app_running = !self.subscribers.is_empty();
        self.send(
            client,
            Message::Welcome {
                accounts,
                app_running,
            },
        );
    }

    fn list(&self) -> (Vec<ItemSummary>, Vec<FolderSummary>) {
        let mut items = Vec::new();
        let mut folders = Vec::new();
        for a in &self.accounts {
            if let Some(vault) = &a.known.vault {
                folders.extend(vault.folders.iter().map(|f| FolderSummary {
                    account: a.profile.id.clone(),
                    id: f.id.clone(),
                    name: f.name.clone(),
                }));
                items.extend(
                    vault
                        .items
                        .iter()
                        .filter(|i| !i.deleted)
                        .map(|i| ItemSummary::new(&a.profile.id, vault, i)),
                );
            }
        }
        (items, folders)
    }

    fn get(&self, account: &str, id: &str) -> Result<Item, String> {
        let entry = self
            .accounts
            .iter()
            .find(|a| a.profile.id == account)
            .ok_or("No such account")?;
        let vault = entry.known.vault.as_ref().ok_or("The account is locked")?;
        vault
            .item(id)
            .filter(|i| !i.deleted)
            .cloned()
            .ok_or_else(|| "No such item".into())
    }

    /// Returns false when the daemon should stop.
    fn request(&mut self, client: ClientId, request: Request) -> bool {
        match request {
            Request::Account {
                account,
                mut command,
            } => {
                // The security key wait is cancelled through the daemon: a
                // client in another process cannot share the flag.
                if let Command::SignIn(request) = &mut command
                    && let Some(Second::SecurityKey { cancel, .. }) = &request.second
                {
                    self.key_cancels.insert(client, cancel.clone());
                }
                if account.is_empty() {
                    if !self.sign_ins.contains_key(&client) {
                        let worker = self.spawn_worker(None);
                        self.sign_ins.insert(client, worker);
                    }
                    if let Some((_, worker)) = self.sign_ins.get(&client) {
                        worker.send_from(Some(client), command);
                    }
                } else if let Some(entry) = self.accounts.iter().find(|a| a.profile.id == account) {
                    entry.worker.send_from(Some(client), command);
                } else {
                    self.send(
                        client,
                        Message::Event {
                            account,
                            event: Event::Failed {
                                message: "This account is no longer here".into(),
                            },
                        },
                    );
                }
            }
            Request::NewSignIn => {
                let worker = self.spawn_worker(None);
                self.sign_ins.insert(client, worker);
            }
            Request::CancelSecurityKey => {
                if let Some(cancel) = self.key_cancels.remove(&client) {
                    cancel.cancel();
                }
            }
            Request::Show => {
                let subscribers: Vec<ClientId> = self.subscribers.iter().copied().collect();
                for subscriber in subscribers {
                    self.send(subscriber, Message::Show);
                }
            }
            Request::Subscribe => {
                self.subscribers.insert(client);
                self.apps.store(self.subscribers.len(), Ordering::SeqCst);
                for index in 0..self.accounts.len() {
                    self.introduce(client, index);
                }
                self.send(client, Message::SshStatus(self.ssh_status.clone()));
                let waiting: Vec<Message> = self
                    .prompts
                    .iter()
                    .map(|(id, p)| Message::SshPrompt {
                        id: *id,
                        text: p.text.clone(),
                        details: p.details.clone(),
                    })
                    .collect();
                for message in waiting {
                    self.send(client, message);
                }
            }
            Request::ReloadSettings => {
                self.ssh.reload(&self.store.read_settings());
                self.offer_ssh_keys();
            }
            Request::ForgetSshApprovals => self.ssh.bridge.forget_approvals(),
            Request::AnswerSshPrompt { id, allow } => self.answer_prompt(id, allow),
            Request::List => {
                let message = if command_line_allowed(&self.store) {
                    let (items, folders) = self.list();
                    Message::Items { items, folders }
                } else {
                    Message::Denied {
                        message: CLI_OFF.into(),
                    }
                };
                self.send(client, message);
            }
            Request::Get { account, id } => {
                let message = if !command_line_allowed(&self.store) {
                    Message::Denied {
                        message: CLI_OFF.into(),
                    }
                } else {
                    match self.get(&account, &id) {
                        Ok(item) => Message::Item {
                            account,
                            item: Box::new(item),
                        },
                        Err(message) => Message::Denied { message },
                    }
                };
                self.send(client, message);
            }
            Request::Shutdown => return false,
        }
        true
    }

    fn worker_event(&mut self, worker: u64, origin: Origin, event: Event) {
        // A client's sign-in worker.
        let signing_in = self
            .sign_ins
            .iter()
            .find(|(_, (id, _))| *id == worker)
            .map(|(client, _)| *client);
        if let Some(client) = signing_in {
            if let Event::SignedIn { profile, .. } = &event {
                self.adopt(client, (**profile).clone(), &event);
            }
            self.send_event(client, "", event);
            return;
        }
        let Some(index) = self.accounts.iter().position(|a| a.worker_id == worker) else {
            return;
        };
        self.accounts[index].known.learn(&event);
        let vault_changed = vault_of(&event).is_some()
            || matches!(
                event,
                Event::Unlocked { .. }
                    | Event::Synced { .. }
                    | Event::Locked
                    | Event::LoggedOutByServer
                    | Event::Removed
            );
        let account = self.accounts[index].profile.id.clone();
        if matches!(event, Event::Removed) {
            self.accounts.remove(index);
        }
        if vault_changed {
            self.offer_ssh_keys();
        }
        let origin = origin.filter(|c| self.clients.contains_key(c));
        let mut everyone: Vec<ClientId> = self.subscribers.iter().copied().collect();
        if let Some(origin) = origin
            && !everyone.contains(&origin)
        {
            everyone.push(origin);
        }
        match (route(&event), origin) {
            (Route::All, _) | (_, None) => {
                for client in everyone {
                    self.send_event(client, &account, event.clone());
                }
            }
            (Route::Origin, Some(origin)) => self.send_event(origin, &account, event),
            (Route::OriginElseRefresh, Some(origin)) => {
                if let Some(vault) = vault_of(&event) {
                    for client in everyone.into_iter().filter(|c| *c != origin) {
                        let vault = vault.clone();
                        self.send_event(client, &account, Event::Refreshed { vault });
                    }
                }
                self.send_event(origin, &account, event);
            }
        }
    }

    /// A client's sign-in worker signed in: it becomes the account's worker,
    /// replacing the one the account had, and the other clients hear of it.
    fn adopt(&mut self, client: ClientId, profile: Profile, event: &Event) {
        let Some((worker_id, worker)) = self.sign_ins.remove(&client) else {
            return;
        };
        let mut known = Known::default();
        known.learn(event);
        let entry = AccountEntry {
            profile: profile.clone(),
            worker,
            worker_id,
            known,
        };
        let index = match self
            .accounts
            .iter()
            .position(|a| a.profile.id == profile.id)
        {
            Some(index) => {
                self.accounts[index] = entry;
                index
            }
            None => {
                self.accounts.push(entry);
                self.accounts.len() - 1
            }
        };
        let others: Vec<ClientId> = self
            .subscribers
            .iter()
            .copied()
            .filter(|c| *c != client)
            .collect();
        for other in others {
            self.send(
                other,
                Message::AccountAdded {
                    profile: Box::new(profile.clone()),
                },
            );
            self.introduce(other, index);
        }
    }

    /// While no app is connected, the daemon locks the accounts once they
    /// have gone unused for the "Lock after" time. With an app connected,
    /// the app does it: it knows when the user is active.
    fn lock_when_idle(&mut self) {
        if !self.subscribers.is_empty() {
            self.last_use = Instant::now();
            return;
        }
        let unlocked = self.accounts.iter().any(|a| a.known.vault.is_some());
        if !unlocked {
            return;
        }
        if idle_limit(&self.store).is_some_and(|limit| self.last_use.elapsed() >= limit) {
            for entry in self.accounts.iter().filter(|a| a.known.vault.is_some()) {
                entry.worker.send(Command::Lock);
            }
            self.last_use = Instant::now();
        }
    }

    fn run(mut self, inputs: Receiver<Input>) {
        loop {
            let input = match inputs.recv_timeout(Duration::from_secs(1)) {
                Ok(input) => input,
                Err(RecvTimeoutError::Timeout) => {
                    self.lock_when_idle();
                    self.expire_prompts();
                    continue;
                }
                Err(RecvTimeoutError::Disconnected) => break,
            };
            match input {
                Input::Connect { client, outbox } => self.connect(client, outbox),
                Input::Disconnect { client } => {
                    self.disconnect(client);
                    if self.subscribers.is_empty() {
                        self.last_use = Instant::now();
                    }
                }
                Input::Request { client, request } => {
                    self.last_use = Instant::now();
                    if !self.request(client, request) {
                        break;
                    }
                }
                Input::Worker {
                    worker,
                    origin,
                    event,
                } => self.worker_event(worker, origin, event),
                Input::Prompt(prompt) => self.prompt(prompt),
            }
        }
        for (_, prompt) in self.prompts.drain() {
            prompt.answer(false);
        }
        for outbox in self.clients.values() {
            let _ = outbox.send(Message::Closing);
        }
        for entry in &self.accounts {
            entry.worker.send(Command::Lock);
        }
    }
}

/// A running daemon. Cloning it gives another handle to the same daemon.
#[derive(Clone)]
pub struct Daemon {
    input: Sender<Input>,
    next_client: Arc<AtomicU64>,
    apps: Arc<AtomicUsize>,
    stopped: Arc<Mutex<Option<Receiver<()>>>>,
}

impl Daemon {
    /// Starts a worker for every account in `store`, the dispatcher and,
    /// when the settings allow, the SSH agent.
    pub fn start(store: Arc<Store>) -> Daemon {
        Self::start_with(store, true)
    }

    /// Like [`Daemon::start`]; `ssh_agent` false never starts the SSH
    /// agent (tests, snapshots).
    pub fn start_with(store: Arc<Store>, ssh_agent: bool) -> Daemon {
        let (input, inputs) = channel();
        let prompts = std::sync::Mutex::new(input.clone());
        let bridge = Arc::new(Bridge::new(move |prompt| {
            let input = prompts.lock().unwrap_or_else(|p| p.into_inner());
            let _ = input.send(Input::Prompt(prompt));
        }));
        let mut ssh = ssh::Host::new(bridge, ssh_agent);
        ssh.reload(&store.read_settings());
        let ssh_status = ssh.status();
        let apps = Arc::new(AtomicUsize::new(0));
        let mut dispatcher = Dispatcher {
            store: store.clone(),
            input: input.clone(),
            next_worker: 0,
            accounts: Vec::new(),
            clients: HashMap::new(),
            sign_ins: HashMap::new(),
            subscribers: HashSet::new(),
            key_cancels: HashMap::new(),
            last_use: Instant::now(),
            ssh,
            ssh_status,
            prompts: HashMap::new(),
            next_prompt: 1,
            apps: apps.clone(),
        };
        for profile in store.profiles() {
            let (worker_id, worker) = dispatcher.spawn_worker(Some(profile.clone()));
            dispatcher.accounts.push(AccountEntry {
                profile,
                worker,
                worker_id,
                known: Known::default(),
            });
        }
        let (done, stopped) = channel::<()>();
        std::thread::Builder::new()
            .name("hushjar-daemon".into())
            .spawn(move || {
                dispatcher.run(inputs);
                drop(done);
            })
            .expect("start the daemon");
        Daemon {
            input,
            next_client: Arc::new(AtomicU64::new(1)),
            apps,
            stopped: Arc::new(Mutex::new(Some(stopped))),
        }
    }

    /// Connects a client in this process. The first message is
    /// [`Message::Welcome`].
    pub fn connect(&self) -> (Client, Receiver<Message>) {
        let id = self.next_client.fetch_add(1, Ordering::Relaxed);
        let (outbox, messages) = channel();
        let _ = self.input.send(Input::Connect { client: id, outbox });
        let client = Client {
            inner: Arc::new(ClientInner::Local {
                id,
                input: self.input.clone(),
            }),
        };
        (client, messages)
    }

    /// Whether an app is connected (subscribed).
    pub fn app_running(&self) -> bool {
        self.apps.load(Ordering::SeqCst) > 0
    }

    /// Stops the daemon, as [`Request::Shutdown`] does.
    pub fn stop(&self) {
        let _ = self.input.send(Input::Request {
            client: 0,
            request: Request::Shutdown,
        });
    }

    /// Waits until a client stops the daemon.
    pub fn wait(&self) {
        let stopped = self
            .stopped
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        if let Some(stopped) = stopped {
            let _ = stopped.recv();
        }
    }
}

type SendFn = dyn Fn(&Request) -> std::io::Result<()> + Send + Sync;

enum ClientInner {
    /// In the daemon's process.
    Local { id: ClientId, input: Sender<Input> },
    /// Over the socket (see [`crate::transport`]).
    Remote(Box<SendFn>),
}

impl Drop for ClientInner {
    fn drop(&mut self) {
        if let ClientInner::Local { id, input } = self {
            let _ = input.send(Input::Disconnect { client: *id });
        }
    }
}

/// A client's handle for sending requests. Clones share the connection,
/// which closes when the last one is dropped.
#[derive(Clone)]
pub struct Client {
    inner: Arc<ClientInner>,
}

impl Client {
    /// A client that hands each request to `send`.
    pub(crate) fn remote(
        send: impl Fn(&Request) -> std::io::Result<()> + Send + Sync + 'static,
    ) -> Self {
        Client {
            inner: Arc::new(ClientInner::Remote(Box::new(send))),
        }
    }

    pub fn send(&self, request: Request) {
        match &*self.inner {
            ClientInner::Local { id, input } => {
                let _ = input.send(Input::Request {
                    client: *id,
                    request,
                });
            }
            ClientInner::Remote(send) => {
                let _ = send(&request);
            }
        }
    }

    /// Sends a command to an account's worker (the empty account is this
    /// client's sign-in worker).
    pub fn command(&self, account: &str, command: Command) {
        self.send(Request::Account {
            account: account.to_string(),
            command,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_stay_with_the_client_that_asked() {
        assert_eq!(route(&Event::PasswordVerified), Route::Origin);
        assert_eq!(
            route(&Event::Failed {
                message: String::new()
            }),
            Route::Origin
        );
        assert_eq!(route(&Event::Locked), Route::All);
        assert_eq!(
            route(&Event::Changed {
                vault: Vault::default(),
                message: String::new()
            }),
            Route::OriginElseRefresh
        );
    }

    #[test]
    fn ssh_prompts_go_to_the_app_and_fail_without_one() {
        let (store, dir) = temp_store();
        let daemon = Daemon::start_with(store, false);
        let (cli, cli_rx) = daemon.connect();
        assert!(matches!(cli_rx.recv().unwrap(), Message::Welcome { .. }));
        // Only huja is connected: nobody can answer, so the request fails.
        let (prompt, answer) = Prompt::new("ssh wants a key");
        daemon.input.send(Input::Prompt(prompt)).unwrap();
        assert!(!answer.recv().unwrap());

        let (app, app_rx) = daemon.connect();
        app.send(Request::Subscribe);
        let (prompt, answer) = Prompt::new("ssh wants a key");
        daemon.input.send(Input::Prompt(prompt)).unwrap();
        let id = loop {
            match app_rx.recv().unwrap() {
                Message::SshPrompt { id, text, .. } => {
                    assert_eq!(text, "ssh wants a key");
                    break id;
                }
                _ => continue,
            }
        };
        app.send(Request::AnswerSshPrompt { id, allow: true });
        assert!(answer.recv().unwrap());
        assert!(
            matches!(app_rx.recv().unwrap(), Message::SshPromptDone { id: done } if done == id)
        );

        // An app that goes away leaves its open prompts refused.
        let (prompt, answer) = Prompt::new("again");
        daemon.input.send(Input::Prompt(prompt)).unwrap();
        while !matches!(app_rx.recv().unwrap(), Message::SshPrompt { .. }) {}
        drop(app);
        assert!(!answer.recv().unwrap());
        drop(cli);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn idle_limit_follows_the_lock_after_setting() {
        let (store, dir) = temp_store();
        assert_eq!(idle_limit(&store), Some(Duration::from_secs(15 * 60)));
        store
            .write_settings(&serde_json::json!({"prefs": {"lock_after": 0}}))
            .unwrap();
        assert_eq!(idle_limit(&store), Some(Duration::from_secs(60)));
        store
            .write_settings(&serde_json::json!({"prefs": {"lock_after": 6}}))
            .unwrap();
        assert_eq!(idle_limit(&store), None);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn replay_brings_a_new_client_up_to_date() {
        let mut known = Known::default();
        assert!(known.replay().is_empty());
        known.learn(&Event::Unlocked {
            vault: Vault::default(),
            synced_at: Some(5),
        });
        known.learn(&Event::NeedsSignIn { two_factor: vec![] });
        let replay = known.replay();
        assert!(matches!(
            replay[0],
            Event::Unlocked {
                synced_at: Some(5),
                ..
            }
        ));
        assert!(matches!(replay[1], Event::NeedsSignIn { .. }));
        known.learn(&Event::Locked);
        assert!(
            known
                .replay()
                .iter()
                .all(|e| !matches!(e, Event::Unlocked { .. }))
        );
    }

    fn temp_store() -> (Arc<Store>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "hushjar-daemon-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        (Arc::new(Store::open(dir.clone()).unwrap()), dir)
    }

    #[test]
    fn welcomes_clients_and_stops_on_request() {
        let (store, dir) = temp_store();
        let daemon = Daemon::start_with(store, false);
        let (a, a_rx) = daemon.connect();
        let (_b, b_rx) = daemon.connect();
        assert!(
            matches!(a_rx.recv().unwrap(), Message::Welcome { accounts, .. } if accounts.is_empty())
        );
        assert!(matches!(b_rx.recv().unwrap(), Message::Welcome { .. }));
        // A command for an account that is not there fails for that client only.
        a.command("nobody", Command::Sync);
        assert!(matches!(
            a_rx.recv().unwrap(),
            Message::Event {
                event: Event::Failed { .. },
                ..
            }
        ));
        a.send(Request::Shutdown);
        assert!(matches!(a_rx.recv().unwrap(), Message::Closing));
        assert!(matches!(b_rx.recv().unwrap(), Message::Closing));
        let _ = std::fs::remove_dir_all(dir);
    }
}
