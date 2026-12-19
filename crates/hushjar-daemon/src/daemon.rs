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

use hushjar_core::api::{AuthRequest, Device, Server, TwoFactorProvider};
use hushjar_core::policy::Policies;
use hushjar_core::store::{Profile, Store};
use hushjar_core::vault::{Item, ItemKind, Vault};
use hushjar_core::webauthn::Cancel;
use serde::{Deserialize, Serialize};

use crate::settings::{self, Setting};
use crate::ssh::{self, AskMode, Bridge, Prompt, Status as SshStatus};
use crate::worker::{Command, Event, Origin, Second, Worker};

mod files;

pub use files::SendSummary;

/// The daemon's number for a connected client.
pub type ClientId = u64;

/// What a client asks of the daemon.
#[derive(Serialize, Deserialize)]
pub enum Request {
    /// A command for an account's worker. The empty account is this
    /// client's sign-in worker, for adding an account. A sign-in command
    /// for it without a device signs in as the device the daemon keeps for
    /// that server and email (for [`SIGN_IN_DEVICE_KEPT`] after its last
    /// use), so that separate `huja login` runs continue one sign-in.
    Account { account: String, command: Command },
    /// Starts a fresh sign-in worker for this client, replacing any it had.
    NewSignIn,
    /// Stops waiting for the security key in this client's sign-in.
    CancelSecurityKey,
    /// Asks for every account's state and all changes from now on, vaults
    /// included: what the app needs. Without it a client hears only the
    /// answers to its own commands, and those without vaults. The client
    /// counts as a running app from then on.
    Subscribe,
    /// Subscribes as a terminal approver (`huja configure`): every
    /// account's state and its changes without vaults, the SSH agent's
    /// state, settings changes and the questions for the user, which it
    /// may [`Request::Answer`]. It is not an app: it is not in
    /// [`Message::Welcome`]'s `app_running`, hears no [`Request::Show`],
    /// leaves the idle lock on, and its own requests pass the command
    /// line's checks, so another approver or the app answers them.
    SubscribeApprover,
    /// Asks the subscribed app to bring its window up (a second launch of
    /// the app does this, then quits).
    Show,
    /// Lists the items of the unlocked accounts, without their secrets.
    /// Answered with [`Message::Items`] or [`Message::Denied`].
    List,
    /// Asks for one item. Answered with [`Message::Item`] or
    /// [`Message::Denied`].
    Get { account: String, id: String },
    /// Lists the Sends of the unlocked accounts, without their text or
    /// keys. Answered with [`Message::Sends`] or [`Message::Denied`].
    Sends,
    /// Asks for one Send, key and text included. Answered with
    /// [`Message::Send`] or [`Message::Denied`].
    GetSend { account: String, id: String },
    /// The settings file changed: the SSH agent's switch, default and
    /// per-key settings are read again.
    ReloadSettings,
    /// Every "ask the first time" SSH key asks again.
    ForgetSshApprovals,
    /// The user's answer to [`Message::Ask`]. Only an app or a terminal
    /// approver may answer, and never a question about its own request.
    Answer { id: u64, allow: bool },
    /// Changes one setting in the settings file. Answered with
    /// [`Message::SettingsChanged`] or [`Message::Denied`]; the apps and
    /// approvers hear [`Message::SettingsChanged`] too.
    ChangeSetting(Setting),
    /// Stops the daemon. Its accounts go with it, locked.
    Shutdown,
}

/// An account as the welcome shows it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccountInfo {
    pub profile: Profile,
    pub unlocked: bool,
    /// What the command line does with this unlocked account needs the
    /// app's OK; typing the master password into `huja` lifts that.
    #[serde(default)]
    pub asks: bool,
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
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub archived: bool,
    /// In the trash.
    #[serde(default)]
    pub deleted: bool,
    /// The organisation's ID, for an organisation's item.
    #[serde(default)]
    pub organization: Option<String>,
    /// The IDs of the collections it is in.
    #[serde(default)]
    pub collections: Vec<String>,
}

/// A folder of an unlocked account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderSummary {
    pub account: String,
    pub id: String,
    /// "a/b" when nested.
    pub name: String,
}

/// An organisation an unlocked account belongs to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrganizationSummary {
    pub account: String,
    pub id: String,
    pub name: String,
}

/// A collection an unlocked account can see.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionSummary {
    pub account: String,
    pub id: String,
    pub organization: String,
    /// "a/b" when nested.
    pub name: String,
    pub read_only: bool,
}

/// A record's local ID and the server ID that replaced it on upload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdAlias {
    pub account: String,
    pub local: String,
    pub server: String,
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
            favorite: item.favorite,
            archived: item.archived,
            deleted: item.deleted,
            organization: item.organization_id.clone(),
            collections: item.collection_ids.clone(),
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
        /// Whether an app (a subscriber) is connected already. Terminal
        /// approvers do not count.
        app_running: bool,
    },
    /// Bring the window up ([`Request::Show`]).
    Show,
    /// Something happened to an account (the empty account is this
    /// client's sign-in worker).
    Event { account: String, event: Event },
    /// Another client added an account. Its state follows as events.
    AccountAdded { profile: Box<Profile> },
    /// The answer to [`Request::List`]: the items (those in the trash
    /// too), folders, organisations and collections of the unlocked
    /// accounts.
    Items {
        items: Vec<ItemSummary>,
        folders: Vec<FolderSummary>,
        #[serde(default)]
        organizations: Vec<OrganizationSummary>,
        #[serde(default)]
        collections: Vec<CollectionSummary>,
        /// Local IDs of items created here and the server IDs that
        /// replaced them on upload (see `Vault::aliases`).
        #[serde(default)]
        aliases: Vec<IdAlias>,
    },
    /// The answer to [`Request::Get`].
    Item { account: String, item: Box<Item> },
    /// The answer to [`Request::Sends`].
    Sends { sends: Vec<SendSummary> },
    /// The answer to [`Request::GetSend`].
    Send {
        account: String,
        send: Box<hushjar_core::send::SendEntry>,
    },
    /// A request this client may not make, or that cannot be answered now.
    Denied { message: String },
    /// The SSH agent's state, sent to apps and approvers when it changes.
    SshStatus(SshStatus),
    /// Show the unlock form. Only unlocking a vault can release keys.
    SshUnlock { id: u64 },
    /// A program wants to use an SSH key, or `huja` an item: ask the user
    /// and answer with [`Request::Answer`].
    Ask {
        id: u64,
        text: String,
        details: String,
    },
    /// The question was answered (perhaps by another app) or timed out.
    AskDone { id: u64 },
    /// To a command-line client: the request waits for the user's OK in
    /// the app.
    Asking,
    /// The settings file changed through [`Request::ChangeSetting`]: the
    /// answer to it, and news for the apps and approvers, which read the
    /// file again.
    SettingsChanged,
    /// The daemon is stopping.
    Closing,
}

/// What the dispatcher hears.
enum Input {
    Connect {
        client: ClientId,
        outbox: Sender<Message>,
        /// The client's process, when the system says.
        pid: Option<u32>,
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
    SshUnlock(Sender<()>),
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

/// The event with its vault left out, for clients other than apps.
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

/// How long the daemon keeps the device of a sign-in that named none
/// after its last use: a new-device code or an emailed two-step code asked
/// for by one `huja login` must be used by the next as the same device.
pub const SIGN_IN_DEVICE_KEPT: Duration = Duration::from_secs(10 * 60);

/// The devices of sign-ins that named none, by (server, email), with when
/// each was last used.
#[derive(Default)]
struct SignInDevices(HashMap<(String, String), (Device, Instant)>);

impl SignInDevices {
    fn key(server: &Server, email: &str) -> (String, String) {
        (
            server.api.to_ascii_lowercase(),
            hushjar_core::crypto::normalize_email(email),
        )
    }

    /// Gives a sign-in command that names no device the one kept for its
    /// server and email, or a new one that is kept from now on.
    fn fill(&mut self, command: &mut Command, now: Instant) {
        let (server, email, device) = match command {
            Command::SignIn(request) | Command::ResendNewDeviceCode(request) => {
                (&request.server, &request.email, &mut request.device)
            }
            Command::SendEmailCode {
                server,
                email,
                device,
                ..
            }
            | Command::StartDeviceLogin {
                server,
                email,
                device,
            } => (&*server, &*email, device),
            _ => return,
        };
        if device.is_some() {
            return;
        }
        self.0
            .retain(|_, (_, used)| now.saturating_duration_since(*used) < SIGN_IN_DEVICE_KEPT);
        let kept = self
            .0
            .entry(Self::key(server, email))
            .or_insert_with(|| (Device::new(), now));
        kept.1 = now;
        *device = Some(kept.0.clone());
    }

    /// The sign-in finished: its device is the account's now.
    fn forget(&mut self, server: &Server, email: &str) {
        self.0.remove(&Self::key(server, email));
    }
}

/// The command line's account commands that need command-line access but
/// not the app's OK: signing in takes the master password (or another
/// device's approval), unlocking with a PIN takes the PIN, and the
/// fingerprint phrase and the list of login requests hold no secrets.
fn needs_access(command: &Command) -> bool {
    matches!(
        command,
        Command::SignIn(_)
            | Command::SendEmailCode { .. }
            | Command::ResendNewDeviceCode(_)
            | Command::StartDeviceLogin { .. }
            | Command::PollDeviceLogin
            | Command::FinishDeviceLogin { .. }
            | Command::UnlockWithPin { .. }
            | Command::AccountFingerprint
            | Command::CheckLoginRequests
    )
}

/// What "first time" remembers for an account-wide change, in place of an
/// item ID (which these can never be).
fn account_action(command: &Command) -> &'static str {
    match command {
        Command::LogOut => "account:log-out",
        Command::Remove => "account:remove",
        Command::SetPin { .. } => "account:set-pin",
        Command::RemovePin => "account:remove-pin",
        _ => "account:other",
    }
}

/// "approve a login from Linux at 192.0.2.4 (phrase: ...)".
fn login_request_question(request: &AuthRequest, approve: bool, email: &str) -> String {
    let device = match request.device_type.trim() {
        "" => "a device",
        name => name,
    };
    let from = match request.ip_address.trim() {
        "" => device.to_string(),
        ip => format!("{device} at {ip}"),
    };
    let verb = if approve { "approve" } else { "deny" };
    let phrase = hushjar_core::session::request_public_key(request)
        .ok()
        .filter(|der| !der.is_empty())
        .map(|der| {
            hushjar_core::fingerprint::phrase(&hushjar_core::crypto::normalize_email(email), &der)
        })
        .unwrap_or_default();
    if phrase.is_empty() {
        format!("{verb} a login from {from}")
    } else {
        format!("{verb} a login from {from}, fingerprint phrase \u{201c}{phrase}\u{201d}")
    }
}

pub use crate::settings::LOCK_AFTER_SECONDS;

/// Whether the user lets the command line read the vault (on by default).
fn command_line_allowed(store: &Store) -> bool {
    settings::Current::read(&store.read_settings()).cli_access
}

/// How long the accounts may go unused before the daemon locks them, when
/// no app is connected to do it.
fn idle_limit(store: &Store) -> Option<Duration> {
    let index = settings::Current::read(&store.read_settings()).lock_after;
    LOCK_AFTER_SECONDS[index].map(Duration::from_secs)
}

const CLI_OFF: &str = "Command-line access is turned off in Hushjar's settings";
const CLI_NO_APP: &str = "this needs your OK in Hushjar's window or huja configure, and \
     neither is open; run huja unlock to use the account without asking";
const CLI_REFUSED: &str = "not allowed when asked";
const CLI_UNANSWERED: &str = "nobody answered in time";
const CLI_SETTING_NO_APP: &str = "this setting needs your OK in Hushjar's window or huja \
     configure, and neither is open, or the master password typed into huja unlock (after \
     huja lock)";

/// When the command line must ask the app before it reads or changes an
/// item (default: never).
fn command_line_asks(store: &Store) -> AskMode {
    settings::Current::read(&store.read_settings()).cli_ask
}

/// A question waiting for the app's answer.
struct Pending {
    text: String,
    details: String,
    deadline: Instant,
    asker: Asker,
}

impl Pending {
    fn message(&self, id: u64) -> Message {
        if matches!(self.asker, Asker::Unlock(_)) {
            Message::SshUnlock { id }
        } else {
            Message::Ask {
                id,
                text: self.text.clone(),
                details: self.details.clone(),
            }
        }
    }
}

enum Asker {
    /// Concurrent requests share one unlock form and deadline.
    Unlock(Vec<Sender<()>>),
    /// The SSH agent, waiting in its own thread.
    Ssh(Prompt),
    /// A command-line client's request, carried out once allowed. `key`
    /// (account, item) is what "first time" remembers.
    Cli {
        client: ClientId,
        request: Request,
        key: (String, String),
    },
}

impl Asker {
    /// The client whose own request this is, which may not answer it.
    fn client(&self) -> Option<ClientId> {
        match self {
            Asker::Cli { client, .. } => Some(*client),
            Asker::Unlock(_) | Asker::Ssh(_) => None,
        }
    }
}

struct Dispatcher {
    store: Arc<Store>,
    input: Sender<Input>,
    next_worker: u64,
    accounts: Vec<AccountEntry>,
    clients: HashMap<ClientId, Sender<Message>>,
    /// Each client's sign-in worker and its number.
    sign_ins: HashMap<ClientId, (u64, Worker)>,
    /// The apps: clients that asked for everything ([`Request::Subscribe`]).
    apps: HashSet<ClientId>,
    /// Terminal approvers ([`Request::SubscribeApprover`]): they hear the
    /// accounts' state without vaults and the questions, and may answer.
    approvers: HashSet<ClientId>,
    /// The security key wait of each client's sign-in.
    key_cancels: HashMap<ClientId, Cancel>,
    /// When a client last asked for something, for the idle lock.
    last_use: Instant,
    ssh: ssh::Host,
    ssh_status: SshStatus,
    /// Questions waiting for the app's answer.
    prompts: HashMap<u64, Pending>,
    next_prompt: u64,
    /// Each client's process, for the questions about its requests.
    pids: HashMap<ClientId, u32>,
    /// Accounts whose master password was typed into the command line
    /// since they unlocked: it may use them without asking.
    vouched: HashSet<String>,
    /// (client, account) whose last unlocking command carried the master
    /// password (the empty account: the client's sign-in worker). Only
    /// those unlocks vouch; a PIN or another device's approval does not.
    typed_password: HashSet<(ClientId, String)>,
    /// Devices for sign-ins that named none.
    sign_in_devices: SignInDevices,
    /// The account whose worker runs a client's login with another device,
    /// to cancel it when the client goes away.
    device_logins: HashMap<ClientId, String>,
    /// (account, item) the user allowed the command line, for "first
    /// time"; and the mode they were allowed under.
    cli_allowed: HashSet<(String, String)>,
    cli_mode: AskMode,
    /// When a command-line client last typed an account's master password,
    /// for the export it asked it for.
    export_verified: HashMap<(ClientId, String), Instant>,
    /// How many apps are subscribed, for [`Daemon::app_running`].
    app_count: Arc<AtomicUsize>,
}

impl Dispatcher {
    fn new(store: Arc<Store>, input: Sender<Input>, ssh_agent: bool) -> Dispatcher {
        let prompts = input.clone();
        let unlocks = input.clone();
        let bridge = Arc::new(Bridge::new(
            move |prompt| {
                let _ = prompts.send(Input::Prompt(prompt));
            },
            move |ready| {
                let _ = unlocks.send(Input::SshUnlock(ready));
            },
        ));
        let mut ssh = ssh::Host::new(bridge, ssh_agent);
        ssh.reload(&store.read_settings());
        let ssh_status = ssh.status();
        let mut dispatcher = Dispatcher {
            store: store.clone(),
            input,
            next_worker: 0,
            accounts: Vec::new(),
            clients: HashMap::new(),
            sign_ins: HashMap::new(),
            apps: HashSet::new(),
            approvers: HashSet::new(),
            key_cancels: HashMap::new(),
            last_use: Instant::now(),
            ssh,
            ssh_status,
            prompts: HashMap::new(),
            next_prompt: 1,
            pids: HashMap::new(),
            vouched: HashSet::new(),
            typed_password: HashSet::new(),
            sign_in_devices: SignInDevices::default(),
            device_logins: HashMap::new(),
            cli_allowed: HashSet::new(),
            cli_mode: AskMode::Always,
            export_verified: HashMap::new(),
            app_count: Arc::new(AtomicUsize::new(0)),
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
        dispatcher
    }

    /// The apps and the terminal approvers: who hears the accounts' state,
    /// the SSH agent's and the questions for the user.
    fn listeners(&self) -> Vec<ClientId> {
        let mut listeners: Vec<ClientId> = self.apps.iter().copied().collect();
        listeners.extend(self.approvers.iter().copied());
        listeners.sort_unstable();
        listeners
    }

    /// Who may answer a question asked for `asker`: every app and approver
    /// but the client whose own request it is.
    fn answerers(&self, asker: Option<ClientId>) -> Vec<ClientId> {
        let mut answerers = self.listeners();
        answerers.retain(|c| Some(*c) != asker);
        answerers
    }

    fn count_apps(&self) {
        self.app_count.store(self.apps.len(), Ordering::SeqCst);
    }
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

    /// Sends an event, without vaults to clients other than apps.
    fn send_event(&mut self, client: ClientId, account: &str, event: Event) {
        let event = if self.apps.contains(&client) {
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
        if self.clients.remove(&client).is_none() {
            return;
        }
        self.sign_ins.remove(&client);
        self.apps.remove(&client);
        self.approvers.remove(&client);
        self.count_apps();
        // A security key wait or a login request nobody waits for ends.
        if let Some(cancel) = self.key_cancels.remove(&client) {
            cancel.cancel();
        }
        if let Some(account) = self.device_logins.remove(&client)
            && let Some(entry) = self.accounts.iter().find(|a| a.profile.id == account)
        {
            entry.worker.send(Command::CancelDeviceLogin);
        }
        self.typed_password.retain(|(c, _)| *c != client);
        self.pids.remove(&client);
        self.forget_password_typed(Some(client), None);
        // Nobody is left to answer; and nobody waits for what this client
        // asked.
        let gone: Vec<u64> = self
            .prompts
            .iter()
            .filter(|(_, p)| {
                p.asker.client() == Some(client) || self.answerers(p.asker.client()).is_empty()
            })
            .map(|(id, _)| *id)
            .collect();
        for id in gone {
            self.answer_prompt(id, false, CLI_NO_APP);
        }
    }

    /// Sends the apps and the approvers a message.
    fn tell_listeners(&mut self, message: impl Fn() -> Message) {
        for listener in self.listeners() {
            self.send(listener, message());
        }
    }

    /// Offers the SSH keys of the unlocked vaults and tells the apps and
    /// approvers when the agent's state changed.
    fn offer_ssh_keys(&mut self) {
        self.ssh.offer(
            self.accounts
                .iter()
                .filter_map(|a| Some((a.profile.id.as_str(), a.known.vault.as_ref()?))),
        );
        let status = self.ssh.status();
        if status != self.ssh_status {
            self.ssh_status = status.clone();
            self.tell_listeners(|| Message::SshStatus(status.clone()));
        }
        if !self.needs_ssh_unlock()
            && let Some(id) = self
                .prompts
                .iter()
                .find_map(|(&id, p)| matches!(p.asker, Asker::Unlock(_)).then_some(id))
        {
            self.answer_prompt(id, true, CLI_REFUSED);
        }
    }

    fn needs_ssh_unlock(&self) -> bool {
        self.ssh_status.socket.is_ok()
            && self.ssh_status.keys == 0
            && self.accounts.iter().any(|a| a.known.vault.is_none())
    }

    fn ssh_unlock(&mut self, ready: Sender<()>) {
        if !self.needs_ssh_unlock() {
            // A vault may have opened since the connection checked.
            let _ = ready.send(());
            return;
        }
        for pending in self.prompts.values_mut() {
            if let Asker::Unlock(waiting) = &mut pending.asker {
                waiting.push(ready);
                return;
            }
        }
        self.ask(Pending {
            text: String::new(),
            details: String::new(),
            deadline: Instant::now() + ssh::PROMPT_TIMEOUT,
            asker: Asker::Unlock(vec![ready]),
        });
    }

    /// An SSH key needs an approval: the apps and approvers ask the user.
    /// Without one there is nobody to ask, and the request is refused.
    fn prompt(&mut self, prompt: Prompt) {
        self.ask(Pending {
            text: prompt.text.clone(),
            details: prompt.details.clone(),
            deadline: prompt.deadline,
            asker: Asker::Ssh(prompt),
        });
    }

    /// Puts a question to the apps and approvers, or refuses it when there
    /// is none. A client's own request is never put to that client.
    fn ask(&mut self, pending: Pending) {
        let answerers = self.answerers(pending.asker.client());
        if answerers.is_empty() {
            self.refuse(pending.asker, CLI_NO_APP);
            return;
        }
        let id = self.next_prompt;
        self.next_prompt += 1;
        self.prompts.insert(id, pending);
        for client in answerers {
            if let Some(p) = self.prompts.get(&id) {
                self.send(client, p.message(id));
            }
        }
    }

    fn refuse(&mut self, asker: Asker, message: &str) {
        match asker {
            Asker::Unlock(_) => {} // Dropping the senders releases every waiter.
            Asker::Ssh(prompt) => prompt.answer(false),
            Asker::Cli {
                client, request, ..
            } => self.deny(client, &request, message),
        }
    }

    /// Turns down a request: [`Message::Denied`], or a failure event for
    /// an account command.
    fn deny(&mut self, client: ClientId, request: &Request, message: &str) {
        let message = message.to_string();
        if let Request::Account { account, .. } = request {
            let event = Event::Failed { message };
            self.send_event(client, &account.clone(), event);
        } else {
            self.send(client, Message::Denied { message });
        }
    }

    /// `refusal`: what a refused command-line request hears.
    fn answer_prompt(&mut self, id: u64, allow: bool, refusal: &str) {
        let Some(pending) = self.prompts.remove(&id) else {
            return;
        };
        self.tell_listeners(|| Message::AskDone { id });
        match pending.asker {
            Asker::Unlock(waiting) if allow && self.ssh_status.keys > 0 => {
                for ready in waiting {
                    let _ = ready.send(());
                }
            }
            Asker::Ssh(prompt) => prompt.answer(allow),
            Asker::Cli {
                client,
                request,
                key,
            } if allow => {
                // A settings change is never remembered.
                if self.cli_mode == AskMode::FirstTime && !key.0.is_empty() {
                    self.cli_allowed.insert(key);
                }
                self.handle(client, request);
            }
            asker => self.refuse(asker, refusal),
        }
    }

    /// Lets a command-line request through, turns it down, or asks the
    /// app first. `None` when it was dealt with here. Every client but an
    /// app is the command line here, terminal approvers too.
    fn check_command_line(&mut self, client: ClientId, request: Request) -> Option<Request> {
        let app = self.apps.contains(&client);
        if !app && matches!(request, Request::ChangeSetting(_)) {
            return self.check_setting(client, request);
        }
        let key = match &request {
            Request::List | Request::Sends if !command_line_allowed(&self.store) => {
                self.deny(client, &request, CLI_OFF);
                return None;
            }
            Request::NewSignIn if !app && !command_line_allowed(&self.store) => {
                self.deny(client, &request, CLI_OFF);
                return None;
            }
            Request::Get { account, id } | Request::GetSend { account, id } => {
                (account.clone(), id.clone())
            }
            Request::Account { account, command } if !app => match command {
                Command::Save(item) => (account.clone(), item.id.clone()),
                Command::Trash(id) | Command::Restore(id) | Command::Delete(id) => {
                    (account.clone(), id.clone())
                }
                Command::CreateFolder(_) => (account.clone(), String::new()),
                Command::Archive(id)
                | Command::Unarchive(id)
                | Command::MoveToOrganization { item: id, .. }
                | Command::SetCollections { item: id, .. }
                | Command::RemovePasskey { item: id, .. } => (account.clone(), id.clone()),
                Command::RenameFolder { .. }
                | Command::RenameFolderTree { .. }
                | Command::DeleteFolder(_) => (account.clone(), String::new()),
                Command::LogOut | Command::Remove | Command::SetPin { .. } | Command::RemovePin => {
                    (account.clone(), account_action(command).to_string())
                }
                Command::AnswerLoginRequest { request, .. } => {
                    (account.clone(), request.id.clone())
                }
                command if needs_access(command) => {
                    if !command_line_allowed(&self.store) {
                        self.deny(client, &request, CLI_OFF);
                        return None;
                    }
                    return Some(request);
                }
                command => match files::gate_key(command) {
                    Some(id) => (account.clone(), id),
                    None => return Some(request),
                },
            },
            _ => return Some(request),
        };
        // An item's local ID and the server ID that replaced it are one item.
        let key = (key.0.clone(), self.canonical_id(&key.0, &key.1));
        if !command_line_allowed(&self.store) {
            self.deny(client, &request, CLI_OFF);
            return None;
        }
        if let Request::Account { account, command } = &request
            && !app
            && let Some(refusal) = self.refuse_files(client, account, command)
        {
            self.deny(client, &request, refusal);
            return None;
        }
        let mode = command_line_asks(&self.store);
        if mode != self.cli_mode {
            self.cli_mode = mode;
            self.cli_allowed.clear();
        }
        if app
            || mode == AskMode::Always
            || self.vouched.contains(&key.0)
            || mode == AskMode::FirstTime && self.cli_allowed.contains(&key)
        {
            return Some(request);
        }
        if self.answerers(Some(client)).is_empty() {
            self.deny(client, &request, CLI_NO_APP);
            return None;
        }
        self.ask_for_command_line(client, request, key);
        None
    }

    /// A settings change from a command-line client: one that loosens the
    /// protection the user chose (fewer questions, longer unlocked, the
    /// agent or a key offered) needs the app's OK, whatever `cli_ask` says,
    /// unless the master password of every unlocked account was typed
    /// into the command line. Other changes go ahead.
    fn check_setting(&mut self, client: ClientId, request: Request) -> Option<Request> {
        let Request::ChangeSetting(setting) = &request else {
            return Some(request);
        };
        if !command_line_allowed(&self.store) {
            self.deny(client, &request, CLI_OFF);
            return None;
        }
        let now = settings::Current::read(&self.store.read_settings());
        let mut unlocked = self
            .accounts
            .iter()
            .filter(|a| a.known.vault.is_some())
            .peekable();
        let vouched =
            unlocked.peek().is_some() && unlocked.all(|a| self.vouched.contains(&a.profile.id));
        if !setting.loosens(&now) || vouched {
            return Some(request);
        }
        if self.answerers(Some(client)).is_empty() {
            self.deny(client, &request, CLI_SETTING_NO_APP);
            return None;
        }
        self.ask_for_command_line(client, request, (String::new(), String::new()));
        None
    }

    /// Puts a command-line request to the app; it is carried out once
    /// allowed.
    fn ask_for_command_line(&mut self, client: ClientId, request: Request, key: (String, String)) {
        let text = self.describe_command_line(&request);
        let details = self
            .pids
            .get(&client)
            .map(|pid| ssh::details(&hushjar_agent::describe_process(*pid)))
            .unwrap_or_default();
        self.send(client, Message::Asking);
        self.ask(Pending {
            text,
            details,
            deadline: Instant::now() + ssh::PROMPT_TIMEOUT,
            asker: Asker::Cli {
                client,
                request,
                key,
            },
        });
    }

    /// The question about a command-line request, as the app shows it.
    fn describe_command_line(&self, request: &Request) -> String {
        let entry = |account: &str| self.accounts.iter().find(|a| a.profile.id == account);
        let name = |account: &str, id: &str| {
            entry(account)
                .and_then(|a| a.known.vault.as_ref())
                .and_then(|v| v.item(id))
                .map(|i| format!("\u{201c}{}\u{201d}", i.name))
                .unwrap_or_else(|| "an item".into())
        };
        let folder_name = |account: &str, id: &str| {
            entry(account)
                .and_then(|a| a.known.vault.as_ref())
                .and_then(|v| v.folders.iter().find(|f| f.id == id))
                .map(|f| format!("\u{201c}{}\u{201d}", f.name))
                .unwrap_or_else(|| "a folder".into())
        };
        let organization_name = |account: &str, id: &str| {
            entry(account)
                .and_then(|a| a.known.vault.as_ref())
                .and_then(|v| v.organizations.iter().find(|o| o.id == id))
                .map(|o| format!("the organisation \u{201c}{}\u{201d}", o.name))
                .unwrap_or_else(|| "an organisation".into())
        };
        let (account, what) = match request {
            Request::Get { account, id } => (account, format!("read {}", name(account, id))),
            Request::GetSend { account, id } => (account, self.describe_get_send(account, id)),
            Request::Account { account, command } => {
                let what = match command {
                    Command::Save(item) if name(account, &item.id) == "an item" => {
                        format!("add \u{201c}{}\u{201d}", item.name)
                    }
                    Command::Save(item) => format!("change {}", name(account, &item.id)),
                    Command::Trash(id) => format!("move {} to the trash", name(account, id)),
                    Command::Restore(id) => format!("restore {}", name(account, id)),
                    Command::Delete(id) => format!("delete {} for good", name(account, id)),
                    Command::CreateFolder(folder) => {
                        format!("create the folder \u{201c}{folder}\u{201d}")
                    }
                    Command::Archive(id) => format!("archive {}", name(account, id)),
                    Command::Unarchive(id) => {
                        format!("take {} out of the archive", name(account, id))
                    }
                    Command::MoveToOrganization {
                        item, organization, ..
                    } => format!(
                        "move {} to {}",
                        name(account, item),
                        organization_name(account, organization)
                    ),
                    Command::SetCollections { item, .. } => {
                        format!("change the collections of {}", name(account, item))
                    }
                    Command::RemovePasskey { item, .. } => {
                        format!("remove a passkey from {}", name(account, item))
                    }
                    Command::RenameFolder { id, name: new } => format!(
                        "rename the folder {} to \u{201c}{new}\u{201d}",
                        folder_name(account, id)
                    ),
                    Command::RenameFolderTree { old, new } => {
                        format!("rename the folder \u{201c}{old}\u{201d} to \u{201c}{new}\u{201d}")
                    }
                    Command::DeleteFolder(id) => {
                        format!("delete the folder {}", folder_name(account, id))
                    }
                    Command::LogOut => "log out".into(),
                    Command::Remove => "remove the account from this computer".into(),
                    Command::SetPin { .. } => "set a PIN for unlocking".into(),
                    Command::RemovePin => "remove the PIN".into(),
                    Command::AnswerLoginRequest { request, approve } => {
                        let email = entry(account).map(|a| a.profile.email.as_str());
                        login_request_question(request, *approve, email.unwrap_or_default())
                    }
                    command => self
                        .describe_files(account, command)
                        .unwrap_or_else(|| "use the vault".into()),
                };
                (account, what)
            }
            Request::ChangeSetting(setting) => {
                let what = setting.describe(|id| {
                    let (account, item) = id.split_once('/')?;
                    let vault = entry(account)?.known.vault.as_ref()?;
                    Some(vault.item(item)?.name.clone())
                });
                return format!("huja wants to {what}");
            }
            _ => return "huja wants to use the vault".into(),
        };
        match entry(account) {
            Some(a) => format!("huja wants to {what} ({})", a.profile.email),
            None => format!("huja wants to {what}"),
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
            self.answer_prompt(id, false, CLI_UNANSWERED);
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

    fn connect(&mut self, client: ClientId, outbox: Sender<Message>, pid: Option<u32>) {
        self.clients.insert(client, outbox);
        if let Some(pid) = pid {
            self.pids.insert(client, pid);
        }
        let asking =
            command_line_asks(&self.store) != AskMode::Always && command_line_allowed(&self.store);
        let accounts = self
            .accounts
            .iter()
            .map(|a| {
                let unlocked = a.known.vault.is_some();
                AccountInfo {
                    profile: a.profile.clone(),
                    unlocked,
                    asks: unlocked && asking && !self.vouched.contains(&a.profile.id),
                }
            })
            .collect();
        let app_running = !self.apps.is_empty();
        self.send(
            client,
            Message::Welcome {
                accounts,
                app_running,
            },
        );
    }

    fn list(&self) -> Message {
        let mut items = Vec::new();
        let mut folders = Vec::new();
        let mut organizations = Vec::new();
        let mut collections = Vec::new();
        let mut aliases = Vec::new();
        for a in &self.accounts {
            if let Some(vault) = &a.known.vault {
                let account = &a.profile.id;
                aliases.extend(vault.aliases.iter().map(|(local, server)| IdAlias {
                    account: account.clone(),
                    local: local.clone(),
                    server: server.clone(),
                }));
                folders.extend(vault.folders.iter().map(|f| FolderSummary {
                    account: account.clone(),
                    id: f.id.clone(),
                    name: f.name.clone(),
                }));
                organizations.extend(vault.organizations.iter().map(|o| OrganizationSummary {
                    account: account.clone(),
                    id: o.id.clone(),
                    name: o.name.clone(),
                }));
                collections.extend(vault.collections.iter().map(|c| CollectionSummary {
                    account: account.clone(),
                    id: c.id.clone(),
                    organization: c.organization_id.clone(),
                    name: c.name.clone(),
                    read_only: c.read_only,
                }));
                items.extend(
                    vault
                        .items
                        .iter()
                        .map(|i| ItemSummary::new(account, vault, i)),
                );
            }
        }
        Message::Items {
            items,
            folders,
            organizations,
            collections,
            aliases,
        }
    }

    /// Writes a settings change and tells whoever needs to know.
    fn change_setting(&mut self, client: ClientId, setting: &Setting) {
        let mut contents = self.store.read_settings();
        let written = setting.apply(&mut contents).and_then(|()| {
            self.store
                .write_settings(&contents)
                .map_err(|e| e.to_string())
        });
        if let Err(e) = written {
            let message = format!("could not save the settings: {e}");
            self.send(client, Message::Denied { message });
            return;
        }
        self.ssh.reload(&self.store.read_settings());
        self.offer_ssh_keys();
        self.tell_listeners(|| Message::SettingsChanged);
        if !self.apps.contains(&client) && !self.approvers.contains(&client) {
            self.send(client, Message::SettingsChanged);
        }
    }

    /// The current ID of a record of `account`: the server's ID for a
    /// local one that was replaced on upload (see `Vault::aliases`).
    fn canonical_id(&self, account: &str, id: &str) -> String {
        self.accounts
            .iter()
            .find(|a| a.profile.id == account)
            .and_then(|a| a.known.vault.as_ref())
            .map_or(id, |v| v.resolve(id))
            .to_string()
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
        match self.check_command_line(client, request) {
            Some(request) => self.handle(client, request),
            None => true,
        }
    }

    /// Carries out a request that may go ahead. False when the daemon
    /// should stop.
    fn handle(&mut self, client: ClientId, request: Request) -> bool {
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
                self.note_command(client, &account, &command);
                if account.is_empty() {
                    self.sign_in_devices.fill(&mut command, Instant::now());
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
            // Only an app has a window to show.
            Request::Show => {
                let apps: Vec<ClientId> = self.apps.iter().copied().collect();
                for app in apps {
                    self.send(app, Message::Show);
                }
            }
            Request::Subscribe => {
                self.approvers.remove(&client);
                self.apps.insert(client);
                self.count_apps();
                self.catch_up(client);
            }
            Request::SubscribeApprover => {
                self.apps.remove(&client);
                self.approvers.insert(client);
                self.count_apps();
                self.catch_up(client);
            }
            Request::ReloadSettings => {
                self.ssh.reload(&self.store.read_settings());
                self.offer_ssh_keys();
            }
            Request::ForgetSshApprovals => self.ssh.bridge.forget_approvals(),
            Request::Answer { id, allow } if self.may_answer(client, id) => {
                self.answer_prompt(id, allow, CLI_REFUSED)
            }
            Request::Answer { .. } => {}
            Request::ChangeSetting(setting) => self.change_setting(client, &setting),
            Request::List => {
                let list = self.list();
                self.send(client, list);
            }
            Request::Get { account, id } => {
                let message = match self.get(&account, &id) {
                    Ok(item) => Message::Item {
                        account,
                        item: Box::new(item),
                    },
                    Err(message) => Message::Denied { message },
                };
                self.send(client, message);
            }
            Request::Sends => {
                let sends = self.list_sends();
                self.send(client, Message::Sends { sends });
            }
            Request::GetSend { account, id } => {
                let message = match self.get_send(&account, &id) {
                    Ok(send) => Message::Send {
                        account,
                        send: Box::new(send),
                    },
                    Err(message) => Message::Denied { message },
                };
                self.send(client, message);
            }
            Request::Shutdown => return false,
        }
        true
    }

    /// Brings a new app or approver up to date: every account's state, the
    /// SSH agent's, and the questions waiting that it may answer.
    fn catch_up(&mut self, client: ClientId) {
        for index in 0..self.accounts.len() {
            self.introduce(client, index);
        }
        self.send(client, Message::SshStatus(self.ssh_status.clone()));
        let waiting: Vec<Message> = self
            .prompts
            .iter()
            .filter(|(_, p)| p.asker.client() != Some(client))
            .map(|(&id, p)| p.message(id))
            .collect();
        for message in waiting {
            self.send(client, message);
        }
    }

    /// Whether `client` may answer question `id`: an app or approver, and
    /// the question is not about its own request.
    fn may_answer(&self, client: ClientId, id: u64) -> bool {
        (self.apps.contains(&client) || self.approvers.contains(&client))
            && self
                .prompts
                .get(&id)
                .is_some_and(|p| p.asker.client() != Some(client))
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
                self.sign_in_devices.forget(&profile.server, &profile.email);
                if self.typed_password.contains(&(client, String::new()))
                    && !self.apps.contains(&client)
                {
                    self.vouched.insert(profile.id.clone());
                }
                self.adopt(client, (**profile).clone(), &event);
                self.offer_ssh_keys();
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
        self.learn_vouching(&account, origin, &event);
        if vault_changed {
            self.offer_ssh_keys();
        }
        let origin = origin.filter(|c| self.clients.contains_key(c));
        let mut everyone = self.listeners();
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
                        // An account signed in again is unlocked for the others.
                        let news = match &event {
                            Event::SignedIn { synced_at, .. } => Event::Unlocked {
                                vault,
                                synced_at: *synced_at,
                            },
                            _ => Event::Refreshed { vault },
                        };
                        self.send_event(client, &account, news);
                    }
                }
                self.send_event(origin, &account, event);
            }
        }
    }

    /// Remembers what a client's command means for vouching and for
    /// cleaning up after it: whether it unlocks with the master password,
    /// and which account's worker runs its login with another device.
    fn note_command(&mut self, client: ClientId, account: &str, command: &Command) {
        let key = (client, account.to_string());
        match command {
            Command::Unlock { .. }
            | Command::VerifyPassword { .. }
            | Command::Reconnect { .. }
            | Command::SignIn(_) => {
                self.typed_password.insert(key);
            }
            Command::UnlockWithPin { .. }
            | Command::UnlockWithUserKey(_)
            | Command::PollDeviceLogin
            | Command::FinishDeviceLogin { .. } => {
                self.typed_password.remove(&key);
            }
            Command::StartDeviceLogin { .. } => {
                self.typed_password.remove(&key);
                if !account.is_empty() {
                    self.device_logins.insert(client, account.to_string());
                }
            }
            Command::CancelDeviceLogin => {
                self.device_logins.remove(&client);
            }
            _ => {}
        }
    }

    /// A master password typed into the command line (to unlock, sign in,
    /// or vouch for an unlocked account) lets it use the account without
    /// asking, until the account locks. A PIN does not.
    fn learn_vouching(&mut self, account: &str, origin: Origin, event: &Event) {
        match event {
            Event::Unlocked { .. } | Event::PasswordVerified | Event::SignedIn { .. } => {
                if let Some(c) = origin
                    && self.clients.contains_key(&c)
                    && !self.apps.contains(&c)
                {
                    if self.typed_password.contains(&(c, account.to_string())) {
                        self.vouched.insert(account.to_string());
                    }
                    if matches!(event, Event::PasswordVerified) {
                        self.note_password_typed(c, account);
                    }
                }
            }
            Event::Locked | Event::LoggedOutByServer | Event::Removed => {
                self.vouched.remove(account);
                self.cli_allowed.retain(|(a, _)| a != account);
                self.forget_password_typed(None, Some(account));
            }
            _ => {}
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
        let mut others = self.listeners();
        others.retain(|c| *c != client);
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
    /// the app does it: it knows when the user is active. A terminal
    /// approver does not: an open `huja configure` is no sign of use.
    fn lock_when_idle(&mut self) {
        if !self.apps.is_empty() {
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
            if !self.prompts.is_empty() {
                self.expire_prompts();
            }
            let input = match inputs.recv_timeout(Duration::from_secs(1)) {
                Ok(input) => input,
                Err(RecvTimeoutError::Timeout) => {
                    self.lock_when_idle();
                    continue;
                }
                Err(RecvTimeoutError::Disconnected) => break,
            };
            match input {
                Input::Connect {
                    client,
                    outbox,
                    pid,
                } => self.connect(client, outbox, pid),
                Input::Disconnect { client } => {
                    self.disconnect(client);
                    if self.apps.is_empty() {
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
                Input::SshUnlock(ready) => self.ssh_unlock(ready),
            }
        }
        let open: Vec<u64> = self.prompts.keys().copied().collect();
        for id in open {
            self.answer_prompt(id, false, CLI_NO_APP);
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
        let dispatcher = Dispatcher::new(store, input.clone(), ssh_agent);
        let apps = dispatcher.app_count.clone();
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
        self.connect_from(None)
    }

    /// Connects a client in process `pid` (the socket server says which),
    /// so that questions about its requests can show what it is.
    pub fn connect_from(&self, pid: Option<u32>) -> (Client, Receiver<Message>) {
        let id = self.next_client.fetch_add(1, Ordering::Relaxed);
        let (outbox, messages) = channel();
        let _ = self.input.send(Input::Connect {
            client: id,
            outbox,
            pid,
        });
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
    use crate::exchange::{ExportFormat, ExportScope};
    use zeroize::Zeroizing;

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
                Message::Ask { id, text, .. } => {
                    assert_eq!(text, "ssh wants a key");
                    break id;
                }
                _ => continue,
            }
        };
        app.send(Request::Answer { id, allow: true });
        assert!(answer.recv().unwrap());
        assert!(matches!(app_rx.recv().unwrap(), Message::AskDone { id: done } if done == id));

        // An app that goes away leaves its open prompts refused.
        let (prompt, answer) = Prompt::new("again");
        daemon.input.send(Input::Prompt(prompt)).unwrap();
        while !matches!(app_rx.recv().unwrap(), Message::Ask { .. }) {}
        drop(app);
        assert!(!answer.recv().unwrap());
        drop(cli);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn ssh_socket_waits_for_unlock_at_startup() {
        use std::process::Command as Process;
        // Run with an isolated socket without changing the test runner's environment.
        if std::env::var_os("HUSHJAR_TEST_SSH_CHILD").is_none() {
            // Keep the socket path below the Unix limit even with a long macOS TMPDIR.
            let dir = std::path::Path::new("/tmp").join(format!("hj-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir(&dir).unwrap();
            let status = Process::new(std::env::current_exe().unwrap())
                .arg("ssh_socket_waits_for_unlock_at_startup")
                .env("HUSHJAR_TEST_SSH_CHILD", "1")
                .env("XDG_RUNTIME_DIR", &dir)
                .status()
                .unwrap();
            let _ = std::fs::remove_dir_all(dir);
            assert!(status.success());
            return;
        }
        if !Process::new("which")
            .args(["ssh-add", "ssh-keygen"])
            .output()
            .is_ok_and(|o| o.status.success())
        {
            eprintln!("Skipping SSH socket test: OpenSSH tools are unavailable");
            return;
        }
        let (store, dir) = store_with_account("every");
        let key = dir.join("test-key");
        let status = Process::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&key)
            .status()
            .unwrap();
        assert!(status.success());
        let daemon = Daemon::start(store.clone());
        let (app, rx) = daemon.connect();
        app.send(Request::Subscribe);
        assert!(matches!(next(&rx), Message::Welcome { .. }));
        let Message::SshStatus(status) = next(&rx) else {
            panic!("missing agent status")
        };
        let socket = status.socket.unwrap();
        assert_eq!(status.keys, 0);
        let list = || {
            Process::new("ssh-add")
                .arg("-L")
                .env("SSH_AUTH_SOCK", &socket)
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap()
        };
        let mut denied = list();
        let Message::SshUnlock { id } = next(&rx) else {
            panic!("missing unlock request")
        };
        app.send(Request::Answer { id, allow: false });
        assert!(matches!(next(&rx), Message::AskDone { .. }));
        assert_eq!(denied.wait().unwrap().code(), Some(1));

        let mut waiting = list();
        assert!(matches!(next(&rx), Message::SshUnlock { .. }));
        let (ready, second) = channel();
        daemon.input.send(Input::SshUnlock(ready)).unwrap();
        assert!(waiting.try_wait().unwrap().is_none());
        let mut item = Item::new(ItemKind::SshKey, None, None);
        item.ssh_key.private_key = std::fs::read_to_string(&key).unwrap();
        let mut vault = Vault::default();
        vault.items.push(item);
        daemon
            .input
            .send(Input::Worker {
                worker: 0,
                origin: None,
                event: Event::Unlocked {
                    vault,
                    synced_at: None,
                },
            })
            .unwrap();
        let output = waiting.wait_with_output().unwrap();
        assert!(output.status.success());
        assert!(output.stdout.starts_with(b"ssh-ed25519 "));
        second.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(matches!(
            next(&rx),
            Message::SshStatus(SshStatus { keys: 1, .. })
        ));
        assert!(matches!(next(&rx), Message::AskDone { .. }));
        store
            .write_settings(&serde_json::json!({"prefs": {"ssh_agent_enabled": false}}))
            .unwrap();
        app.send(Request::ReloadSettings);
        assert!(matches!(
            next(&rx),
            Message::SshStatus(SshStatus { socket: Err(_), .. })
        ));
        assert!(!std::path::Path::new(&socket).exists());
        daemon.stop();
        daemon.wait();
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A store with one (never unlocked) account, `acc-1`.
    fn store_with_account(cli_ask: &str) -> (Arc<Store>, std::path::PathBuf) {
        let (store, dir) = temp_store();
        store
            .save_profile(&Profile {
                id: "acc-1".into(),
                email: "someone@example.invalid".into(),
                server: hushjar_core::api::Server::parse("bitwarden.eu").unwrap(),
                kdf: hushjar_core::crypto::Kdf::Pbkdf2 {
                    iterations: 600_000,
                },
                user_id: "u".into(),
                encrypted_user_key: "2.x|y|z".into(),
                encrypted_private_key: None,
                device: hushjar_core::api::Device::new(),
                tint: [1, 2, 3],
            })
            .unwrap();
        store
            .write_settings(&serde_json::json!({"prefs": {"cli_ask": cli_ask}}))
            .unwrap();
        (store, dir)
    }

    fn get(account: &str) -> Request {
        Request::Get {
            account: account.into(),
            id: "item-1".into(),
        }
    }

    /// The next message other than events.
    fn next(rx: &Receiver<Message>) -> Message {
        loop {
            match rx.recv_timeout(Duration::from_secs(5)).unwrap() {
                Message::Event { .. } => continue,
                message => return message,
            }
        }
    }

    fn denied(message: Message) -> String {
        match message {
            Message::Denied { message } => message,
            _ => panic!("expected a refusal"),
        }
    }

    #[test]
    fn the_command_line_asks_only_when_told() {
        let (store, dir) = store_with_account("always");
        let daemon = Daemon::start_with(store, false);
        let (cli, rx) = daemon.connect();
        assert!(matches!(next(&rx), Message::Welcome { .. }));
        // No asking: the request goes through (and finds the account locked).
        cli.send(get("acc-1"));
        assert_eq!(denied(next(&rx)), "The account is locked");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn asking_without_an_app_fails() {
        let (store, dir) = store_with_account("every");
        let daemon = Daemon::start_with(store, false);
        let (cli, rx) = daemon.connect();
        assert!(matches!(next(&rx), Message::Welcome { .. }));
        cli.send(get("acc-1"));
        assert_eq!(denied(next(&rx)), CLI_NO_APP);
        // Changes ask too, and fail as the account's commands do.
        cli.send(Request::Account {
            account: "acc-1".into(),
            command: Command::Trash("item-1".into()),
        });
        match rx.recv_timeout(Duration::from_secs(5)).unwrap() {
            Message::Event {
                event: Event::Failed { message },
                ..
            } => assert_eq!(message, CLI_NO_APP),
            _ => panic!("expected a failure"),
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    fn ask_id(app_rx: &Receiver<Message>) -> (u64, String) {
        loop {
            if let Message::Ask { id, text, .. } = next(app_rx) {
                return (id, text);
            }
        }
    }

    #[test]
    fn the_app_answers_for_the_command_line() {
        let (store, dir) = store_with_account("first");
        let daemon = Daemon::start_with(store, false);
        let (app, app_rx) = daemon.connect();
        app.send(Request::Subscribe);
        let (cli, rx) = daemon.connect();
        assert!(matches!(next(&rx), Message::Welcome { .. }));

        cli.send(get("acc-1"));
        assert!(matches!(next(&rx), Message::Asking));
        let (id, text) = ask_id(&app_rx);
        assert_eq!(text, "huja wants to read an item (someone@example.invalid)");
        app.send(Request::Answer { id, allow: false });
        assert_eq!(denied(next(&rx)), CLI_REFUSED);

        cli.send(get("acc-1"));
        assert!(matches!(next(&rx), Message::Asking));
        let (id, _) = ask_id(&app_rx);
        app.send(Request::Answer { id, allow: true });
        assert_eq!(denied(next(&rx)), "The account is locked");
        // "First time": allowed once, the item is not asked about again.
        cli.send(get("acc-1"));
        assert_eq!(denied(next(&rx)), "The account is locked");

        // A request whose client goes away is withdrawn from the app.
        cli.send(Request::Get {
            account: "acc-1".into(),
            id: "item-2".into(),
        });
        assert!(matches!(next(&rx), Message::Asking));
        let (id, _) = ask_id(&app_rx);
        drop(cli);
        drop(rx);
        // The daemon notices when it next writes to the client; the
        // in-process client notices at once.
        loop {
            if let Message::AskDone { id: done } = next(&app_rx) {
                assert_eq!(done, id);
                break;
            }
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_password_typed_into_the_command_line_vouches_until_lock() {
        let (store, dir) = store_with_account("every");
        let daemon = Daemon::start_with(store, false);
        let (app, app_rx) = daemon.connect();
        app.send(Request::Subscribe);
        let (cli, rx) = daemon.connect();
        assert!(matches!(next(&rx), Message::Welcome { .. }));
        let worker = |origin, event| Input::Worker {
            worker: 0,
            origin: Some(origin),
            event,
        };
        // huja asks the worker to check a typed password; the worker says
        // it was right.
        cli.command(
            "acc-1",
            Command::VerifyPassword {
                password: Zeroizing::new("typed".into()),
            },
        );
        let verified = worker(id_of(&cli), Event::PasswordVerified);
        daemon.input.send(verified).unwrap();
        cli.send(get("acc-1"));
        assert_eq!(denied(next(&rx)), "The account is locked");
        daemon
            .input
            .send(worker(id_of(&cli), Event::Locked))
            .unwrap();
        // The app's own password checks vouch for nothing.
        let verified = worker(id_of(&app), Event::PasswordVerified);
        daemon.input.send(verified).unwrap();
        cli.send(get("acc-1"));
        assert!(matches!(next(&rx), Message::Asking));
        let (id, _) = ask_id(&app_rx);
        app.send(Request::Answer { id, allow: false });
        assert_eq!(denied(next(&rx)), CLI_REFUSED);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn account_command(command: Command) -> Request {
        Request::Account {
            account: "acc-1".into(),
            command,
        }
    }

    fn failure(rx: &Receiver<Message>) -> String {
        loop {
            match rx.recv_timeout(Duration::from_secs(5)).unwrap() {
                Message::Event {
                    event: Event::Failed { message },
                    ..
                } => return message,
                Message::Asking | Message::Event { .. } => continue,
                _ => panic!("expected a failure"),
            }
        }
    }

    #[test]
    fn item_and_folder_changes_ask_like_saves() {
        let (store, dir) = store_with_account("every");
        let daemon = Daemon::start_with(store, false);
        let (app, app_rx) = daemon.connect();
        app.send(Request::Subscribe);
        let (cli, rx) = daemon.connect();
        assert!(matches!(next(&rx), Message::Welcome { .. }));
        let asked = [
            (Command::Archive("item-1".into()), "archive an item"),
            (
                Command::Unarchive("item-1".into()),
                "take an item out of the archive",
            ),
            (
                Command::MoveToOrganization {
                    item: "item-1".into(),
                    organization: "org-1".into(),
                    collections: vec!["c-1".into()],
                },
                "move an item to an organisation",
            ),
            (
                Command::SetCollections {
                    item: "item-1".into(),
                    collections: vec!["c-1".into()],
                },
                "change the collections of an item",
            ),
            (
                Command::RemovePasskey {
                    item: "item-1".into(),
                    credential: "cred".into(),
                },
                "remove a passkey from an item",
            ),
            (
                Command::RenameFolder {
                    id: "f-1".into(),
                    name: "New".into(),
                },
                "rename the folder a folder to \u{201c}New\u{201d}",
            ),
            (
                Command::RenameFolderTree {
                    old: "Work".into(),
                    new: "Job".into(),
                },
                "rename the folder \u{201c}Work\u{201d} to \u{201c}Job\u{201d}",
            ),
            (
                Command::DeleteFolder("f-1".into()),
                "delete the folder a folder",
            ),
            (Command::Restore("item-1".into()), "restore an item"),
            (Command::Delete("item-1".into()), "delete an item for good"),
        ];
        for (command, what) in asked {
            cli.send(account_command(command));
            assert!(matches!(next(&rx), Message::Asking));
            let (id, text) = ask_id(&app_rx);
            assert_eq!(
                text,
                format!("huja wants to {what} (someone@example.invalid)")
            );
            app.send(Request::Answer { id, allow: false });
            assert_eq!(failure(&rx), CLI_REFUSED);
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn only_an_app_answers_questions() {
        let (store, dir) = store_with_account("every");
        let daemon = Daemon::start_with(store, false);
        let (app, app_rx) = daemon.connect();
        app.send(Request::Subscribe);
        let (cli, rx) = daemon.connect();
        assert!(matches!(next(&rx), Message::Welcome { .. }));
        cli.send(get("acc-1"));
        assert!(matches!(next(&rx), Message::Asking));
        let (id, _) = ask_id(&app_rx);
        // The command line cannot allow its own request.
        cli.send(Request::Answer { id, allow: true });
        app.send(Request::Answer { id, allow: false });
        assert_eq!(denied(next(&rx)), CLI_REFUSED);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn cli_ask(store: &Store) -> AskMode {
        settings::Current::read(&store.read_settings()).cli_ask
    }

    #[test]
    fn loosening_settings_needs_the_app() {
        let (store, dir) = store_with_account("every");
        let daemon = Daemon::start_with(store.clone(), false);
        let (cli, rx) = daemon.connect();
        assert!(matches!(next(&rx), Message::Welcome { .. }));
        // Without the app: nobody can agree to fewer questions.
        cli.send(Request::ChangeSetting(Setting::CliAsk(AskMode::Always)));
        assert_eq!(denied(next(&rx)), CLI_SETTING_NO_APP);
        assert_eq!(cli_ask(&store), AskMode::EveryTime);
        // Locking sooner needs nobody's OK.
        cli.send(Request::ChangeSetting(Setting::LockAfter(0)));
        assert!(matches!(next(&rx), Message::SettingsChanged));
        assert_eq!(idle_limit(&store), Some(Duration::from_secs(60)));

        let (app, app_rx) = daemon.connect();
        app.send(Request::Subscribe);
        cli.send(Request::ChangeSetting(Setting::CliAsk(AskMode::Always)));
        assert!(matches!(next(&rx), Message::Asking));
        let (id, text) = ask_id(&app_rx);
        assert_eq!(text, "huja wants to use items without asking");
        app.send(Request::Answer { id, allow: false });
        assert_eq!(denied(next(&rx)), CLI_REFUSED);
        assert_eq!(cli_ask(&store), AskMode::EveryTime);

        cli.send(Request::ChangeSetting(Setting::CliAsk(AskMode::Always)));
        assert!(matches!(next(&rx), Message::Asking));
        let (id, _) = ask_id(&app_rx);
        app.send(Request::Answer { id, allow: true });
        assert!(matches!(next(&rx), Message::SettingsChanged));
        assert_eq!(cli_ask(&store), AskMode::Always);
        // The app hears of it, to read the file again.
        while !matches!(next(&app_rx), Message::SettingsChanged) {}

        // Asking is not needed for items now, but loosening still asks.
        cli.send(Request::ChangeSetting(Setting::SshDefault(AskMode::Always)));
        assert!(matches!(next(&rx), Message::Asking));
        let (id, text) = ask_id(&app_rx);
        assert_eq!(text, "huja wants to let SSH keys be used without asking");
        app.send(Request::Answer { id, allow: false });
        assert_eq!(denied(next(&rx)), CLI_REFUSED);

        // With command-line access off, nothing changes.
        app.send(Request::ChangeSetting(Setting::CliAccess(false)));
        while !matches!(next(&app_rx), Message::SettingsChanged) {}
        cli.send(Request::ChangeSetting(Setting::LockAfter(0)));
        assert_eq!(denied(next(&rx)), CLI_OFF);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_vouched_command_line_changes_settings_itself() {
        let (store, dir) = store_with_account("every");
        let daemon = Daemon::start_with(store.clone(), false);
        let (cli, rx) = daemon.connect();
        assert!(matches!(next(&rx), Message::Welcome { .. }));
        let ClientInner::Local { id: client, .. } = &*cli.inner else {
            unreachable!()
        };
        // Unlocked with the master password typed into the command line.
        cli.command(
            "acc-1",
            Command::Unlock {
                password: Zeroizing::new("typed".into()),
            },
        );
        daemon
            .input
            .send(Input::Worker {
                worker: 0,
                origin: Some(*client),
                event: Event::Unlocked {
                    vault: Vault::default(),
                    synced_at: None,
                },
            })
            .unwrap();
        cli.send(Request::ChangeSetting(Setting::CliAsk(AskMode::Always)));
        assert!(matches!(next(&rx), Message::SettingsChanged));
        assert_eq!(cli_ask(&store), AskMode::Always);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn lists_show_the_trash_and_organisations() {
        let (store, dir) = store_with_account("always");
        let daemon = Daemon::start_with(store, false);
        let (cli, rx) = daemon.connect();
        assert!(matches!(next(&rx), Message::Welcome { .. }));
        let mut vault = Vault::default();
        let mut kept = Item::new(ItemKind::Login, Some("org-1".into()), None);
        kept.id = "item-1".into();
        kept.collection_ids = vec!["c-1".into()];
        kept.archived = true;
        let mut trashed = Item::new(ItemKind::SecureNote, None, None);
        trashed.id = "item-2".into();
        trashed.deleted = true;
        vault.items = vec![kept, trashed];
        vault.organizations = vec![hushjar_core::vault::Organization {
            id: "org-1".into(),
            name: "Acme".into(),
        }];
        vault.collections = vec![hushjar_core::vault::Collection {
            id: "c-1".into(),
            organization_id: "org-1".into(),
            name: "Team".into(),
            read_only: true,
        }];
        daemon
            .input
            .send(Input::Worker {
                worker: 0,
                origin: None,
                event: Event::Unlocked {
                    vault,
                    synced_at: None,
                },
            })
            .unwrap();
        cli.send(Request::List);
        let Message::Items {
            items,
            organizations,
            collections,
            ..
        } = next(&rx)
        else {
            panic!("expected the items");
        };
        assert_eq!(items.len(), 2);
        assert!(items[0].archived && !items[0].deleted);
        assert_eq!(items[0].organization.as_deref(), Some("org-1"));
        assert_eq!(items[0].collections, ["c-1"]);
        assert!(items[1].deleted);
        assert_eq!(organizations[0].name, "Acme");
        assert!(collections[0].read_only);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn client_id(client: &Client) -> ClientId {
        match &*client.inner {
            ClientInner::Local { id, .. } => *id,
            ClientInner::Remote(_) => unreachable!(),
        }
    }

    /// An event from acc-1's worker (the first worker), caused by `origin`.
    fn from_worker(origin: Option<ClientId>, event: Event) -> Input {
        Input::Worker {
            worker: 0,
            origin,
            event,
        }
    }

    fn export(format: ExportFormat) -> Request {
        account_command(Command::Export {
            scope: ExportScope::Personal,
            format,
            password: None,
            path: std::env::temp_dir().join("hushjar-never-written.json"),
        })
    }

    /// The next failure message, from the gate or the worker's export.
    fn transfer_failure(rx: &Receiver<Message>) -> String {
        loop {
            match rx.recv_timeout(Duration::from_secs(5)).unwrap() {
                Message::Event {
                    event: Event::Failed { message } | Event::TransferFailed { message },
                    ..
                } => return message,
                Message::Asking | Message::Denied { .. } => panic!("expected a failure"),
                _ => continue,
            }
        }
    }

    #[test]
    fn the_command_line_exports_only_right_after_typing_the_master_password() {
        let (store, dir) = store_with_account("every");
        let daemon = Daemon::start_with(store, false);
        let (app, _app_rx) = daemon.connect();
        app.send(Request::Subscribe);
        let (cli, rx) = daemon.connect();
        assert!(matches!(next(&rx), Message::Welcome { .. }));
        cli.send(export(ExportFormat::Json));
        assert_eq!(transfer_failure(&rx), files::EXPORT_NEEDS_PASSWORD);
        // The app's own password check does not count for huja.
        let verified = from_worker(Some(client_id(&app)), Event::PasswordVerified);
        daemon.input.send(verified).unwrap();
        cli.send(export(ExportFormat::Json));
        assert_eq!(transfer_failure(&rx), files::EXPORT_NEEDS_PASSWORD);
        // Typed into huja: the export goes to the worker without asking
        // (the password vouches), and finds the account locked.
        cli.command(
            "acc-1",
            Command::VerifyPassword {
                password: Zeroizing::new("typed".into()),
            },
        );
        let verified = from_worker(Some(client_id(&cli)), Event::PasswordVerified);
        daemon.input.send(verified).unwrap();
        cli.send(export(ExportFormat::Csv));
        assert_eq!(transfer_failure(&rx), "Unlock the account first");
        // One check, one export.
        cli.send(export(ExportFormat::Csv));
        assert_eq!(transfer_failure(&rx), files::EXPORT_NEEDS_PASSWORD);
        // Locking forgets a check not yet used.
        let verified = from_worker(Some(client_id(&cli)), Event::PasswordVerified);
        daemon.input.send(verified).unwrap();
        daemon.input.send(from_worker(None, Event::Locked)).unwrap();
        cli.send(export(ExportFormat::Json));
        assert_eq!(transfer_failure(&rx), files::EXPORT_NEEDS_PASSWORD);
        // The app exports as it likes; the worker finds the account locked.
        let (app2, app2_rx) = daemon.connect();
        app2.send(Request::Subscribe);
        app2.send(export(ExportFormat::Json));
        assert_eq!(transfer_failure(&app2_rx), "Unlock the account first");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn files_and_sends_ask_saying_what_huja_wants() {
        let (store, dir) = store_with_account("every");
        let daemon = Daemon::start_with(store, false);
        let (app, app_rx) = daemon.connect();
        app.send(Request::Subscribe);
        let (cli, rx) = daemon.connect();
        assert!(matches!(next(&rx), Message::Welcome { .. }));
        let parsed = hushjar_core::exchange::import::ParsedImport {
            format: hushjar_core::exchange::import::Format::BitwardenCsv,
            items: vec![],
            folders: vec![],
            skipped: 0,
        };
        let mut send = hushjar_core::send::SendEntry::new(hushjar_core::send::SendKind::Text);
        send.name = "Wi-Fi".into();
        let cases = [
            (
                account_command(Command::DownloadAttachment {
                    item: "item-1".into(),
                    attachment: "a-1".into(),
                    path: "/nowhere".into(),
                    open: false,
                }),
                "save an attachment of an item",
            ),
            (
                account_command(Command::AddAttachment {
                    item: "item-1".into(),
                    path: "/home/sam/notes.txt".into(),
                }),
                "attach \u{201c}notes.txt\u{201d} to an item",
            ),
            (
                account_command(Command::DeleteAttachment {
                    item: "item-1".into(),
                    attachment: "a-1".into(),
                }),
                "delete an attachment of an item",
            ),
            (
                account_command(Command::ParseImport {
                    bytes: zeroize::Zeroizing::new(b"{}".to_vec()),
                    format: None,
                    password: None,
                }),
                "open a file to import",
            ),
            (
                account_command(Command::Import {
                    parsed: Box::new(parsed),
                }),
                "import 0 items",
            ),
            (
                account_command(Command::SaveSend {
                    send: Box::new(send),
                    password: None,
                    remove_password: false,
                }),
                "create the Send \u{201c}Wi-Fi\u{201d}",
            ),
            (
                account_command(Command::DeleteSend("send-1".into())),
                "delete a Send",
            ),
            (
                Request::GetSend {
                    account: "acc-1".into(),
                    id: "send-1".into(),
                },
                "read a Send",
            ),
        ];
        for (request, what) in cases {
            cli.send(request);
            assert!(matches!(next(&rx), Message::Asking));
            let (id, text) = ask_id(&app_rx);
            assert_eq!(
                text,
                format!("huja wants to {what} (someone@example.invalid)")
            );
            app.send(Request::Answer { id, allow: false });
            loop {
                match rx.recv_timeout(Duration::from_secs(5)).unwrap() {
                    Message::Denied { message }
                    | Message::Event {
                        event: Event::Failed { message },
                        ..
                    } => {
                        assert_eq!(message, CLI_REFUSED);
                        break;
                    }
                    _ => continue,
                }
            }
        }
        // Listing Sends has no secrets: it never asks.
        cli.send(Request::Sends);
        assert!(matches!(next(&rx), Message::Sends { sends } if sends.is_empty()));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn policies_and_the_off_switch_stop_huja_sends() {
        let (store, dir) = store_with_account("always");
        let daemon = Daemon::start_with(store.clone(), false);
        let (cli, rx) = daemon.connect();
        assert!(matches!(next(&rx), Message::Welcome { .. }));
        let save = |hide_email| {
            let mut send = hushjar_core::send::SendEntry::new(hushjar_core::send::SendKind::Text);
            send.hide_email = hide_email;
            account_command(Command::SaveSend {
                send: Box::new(send),
                password: None,
                remove_password: false,
            })
        };
        let policies = Policies {
            send_hide_email_disabled: true,
            ..Policies::default()
        };
        let event = from_worker(None, Event::Policies(Box::new(policies)));
        daemon.input.send(event).unwrap();
        cli.send(save(true));
        assert_eq!(
            transfer_failure(&rx),
            "Your organisation does not allow Sends that hide your email"
        );
        // Without hiding the email it reaches the worker: locked, it drops it.
        cli.send(save(false));
        let policies = Policies {
            send_disabled: true,
            ..Policies::default()
        };
        let event = from_worker(None, Event::Policies(Box::new(policies)));
        daemon.input.send(event).unwrap();
        cli.send(save(false));
        assert_eq!(
            transfer_failure(&rx),
            "Your organisation does not allow you to make or change Sends"
        );
        cli.send(Request::GetSend {
            account: "acc-1".into(),
            id: "send-1".into(),
        });
        assert_eq!(denied(next(&rx)), "The account is locked");
        store
            .write_settings(&serde_json::json!({"prefs": {"cli_access": false}}))
            .unwrap();
        cli.send(Request::Sends);
        assert_eq!(denied(next(&rx)), CLI_OFF);
        cli.send(Request::GetSend {
            account: "acc-1".into(),
            id: "send-1".into(),
        });
        assert_eq!(denied(next(&rx)), CLI_OFF);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn sample_profile() -> Profile {
        Profile {
            id: "acc-1".into(),
            email: "someone@example.invalid".into(),
            server: hushjar_core::api::Server::parse("bitwarden.eu").unwrap(),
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

    fn id_of(client: &Client) -> ClientId {
        match &*client.inner {
            ClientInner::Local { id, .. } => *id,
            ClientInner::Remote(_) => unreachable!(),
        }
    }

    /// The next message, skipping the worker's PIN state reports.
    fn next_reply(rx: &Receiver<Message>) -> Message {
        loop {
            match rx.recv_timeout(Duration::from_secs(10)).unwrap() {
                Message::Event {
                    event: Event::PinState { .. } | Event::Policies(_),
                    ..
                } => continue,
                message => return message,
            }
        }
    }

    fn reply_failure(message: Message) -> String {
        match message {
            Message::Event {
                event: Event::Failed { message },
                ..
            } => message,
            Message::Asking => panic!("expected a failure, got Asking"),
            _ => panic!("expected a failure"),
        }
    }

    fn login_request() -> AuthRequest {
        AuthRequest {
            id: "request-1".into(),
            public_key: String::new(),
            device_type: "Linux".into(),
            ip_address: "192.0.2.4".into(),
            created: String::new(),
            key: None,
            master_password_hash: None,
            approved: None,
        }
    }

    #[test]
    fn account_changes_from_the_command_line_ask() {
        let (store, dir) = store_with_account("every");
        let daemon = Daemon::start_with(store, false);
        let (app, app_rx) = daemon.connect();
        app.send(Request::Subscribe);
        let (cli, rx) = daemon.connect();
        assert!(matches!(next(&rx), Message::Welcome { .. }));
        let asked = [
            (Command::LogOut, "log out"),
            (Command::Remove, "remove the account from this computer"),
            (
                Command::SetPin {
                    pin: Zeroizing::new("1234".into()),
                    persist: false,
                },
                "set a PIN for unlocking",
            ),
            (Command::RemovePin, "remove the PIN"),
            (
                Command::AnswerLoginRequest {
                    request: Box::new(login_request()),
                    approve: true,
                },
                "approve a login from Linux at 192.0.2.4",
            ),
            (
                Command::AnswerLoginRequest {
                    request: Box::new(login_request()),
                    approve: false,
                },
                "deny a login from Linux at 192.0.2.4",
            ),
        ];
        for (command, what) in asked {
            cli.command("acc-1", command);
            assert!(matches!(next_reply(&rx), Message::Asking), "{what}");
            let (id, text) = ask_id(&app_rx);
            assert_eq!(
                text,
                format!("huja wants to {what} (someone@example.invalid)")
            );
            app.send(Request::Answer { id, allow: false });
            assert_eq!(reply_failure(next_reply(&rx)), CLI_REFUSED);
        }
        // Signing in, unlocking with a PIN, the fingerprint and the list of
        // login requests go to the worker unasked.
        cli.command(
            "acc-1",
            Command::UnlockWithPin {
                pin: Zeroizing::new("1234".into()),
            },
        );
        assert!(reply_failure(next_reply(&rx)).contains("PIN"));
        // The question shows the phrase to compare with the other device.
        let mut request = login_request();
        request.public_key = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA".into();
        cli.command(
            "acc-1",
            Command::AnswerLoginRequest {
                request: Box::new(request),
                approve: true,
            },
        );
        assert!(matches!(next_reply(&rx), Message::Asking));
        let (_, text) = ask_id(&app_rx);
        assert!(text.contains("fingerprint phrase \u{201c}"), "{text}");
        drop(app);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn command_line_access_off_turns_accounts_away() {
        let (store, dir) = store_with_account("always");
        store
            .write_settings(&serde_json::json!({"prefs": {"cli_access": false}}))
            .unwrap();
        let daemon = Daemon::start_with(store, false);
        let (cli, rx) = daemon.connect();
        assert!(matches!(next(&rx), Message::Welcome { .. }));
        cli.send(Request::NewSignIn);
        assert_eq!(denied(next_reply(&rx)), CLI_OFF);
        let server = Server::parse("http://127.0.0.1:1").unwrap();
        cli.command(
            "",
            Command::SignIn(Box::new(crate::worker::SignInRequest {
                server: server.clone(),
                email: "someone@example.invalid".into(),
                password: Zeroizing::new("pw".into()),
                second: None,
                new_device_code: None,
                device: None,
            })),
        );
        assert_eq!(reply_failure(next_reply(&rx)), CLI_OFF);
        for command in [
            Command::StartDeviceLogin {
                server,
                email: "someone@example.invalid".into(),
                device: None,
            },
            Command::UnlockWithPin {
                pin: Zeroizing::new("1234".into()),
            },
            Command::AccountFingerprint,
            Command::CheckLoginRequests,
            Command::LogOut,
            Command::Remove,
            Command::RemovePin,
        ] {
            cli.command("acc-1", command);
            assert_eq!(reply_failure(next_reply(&rx)), CLI_OFF);
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_typed_password_vouches_and_a_pin_or_device_does_not() {
        let (store, dir) = store_with_account("every");
        let daemon = Daemon::start_with(store, false);
        let (app, app_rx) = daemon.connect();
        app.send(Request::Subscribe);
        let (cli, rx) = daemon.connect();
        assert!(matches!(next(&rx), Message::Welcome { .. }));
        let event = |origin, worker, event| Input::Worker {
            worker,
            origin: Some(origin),
            event,
        };
        let unlocked = || Event::Unlocked {
            vault: Vault::default(),
            synced_at: None,
        };
        // Unlocked with a PIN: huja still asks.
        cli.command(
            "acc-1",
            Command::UnlockWithPin {
                pin: Zeroizing::new("1234".into()),
            },
        );
        daemon
            .input
            .send(event(id_of(&cli), 0, unlocked()))
            .unwrap();
        cli.send(get("acc-1"));
        loop {
            match next_reply(&rx) {
                Message::Asking => break,
                Message::Event { .. } => continue,
                _ => panic!("expected Asking"),
            }
        }
        let (id, _) = ask_id(&app_rx);
        app.send(Request::Answer { id, allow: false });
        assert_eq!(denied(next(&rx)), CLI_REFUSED);

        // A new account signed in with the master password is vouched for.
        cli.send(Request::NewSignIn);
        cli.command(
            "",
            Command::SignIn(Box::new(crate::worker::SignInRequest {
                server: Server::parse("http://127.0.0.1:1").unwrap(),
                email: "new@example.invalid".into(),
                password: Zeroizing::new("pw".into()),
                second: None,
                new_device_code: None,
                device: None,
            })),
        );
        // The unreachable server fails the real attempt.
        assert!(!reply_failure(next_reply(&rx)).is_empty());
        let mut profile = Profile {
            id: "acc-2".into(),
            email: "new@example.invalid".into(),
            ..sample_profile()
        };
        profile.server = Server::parse("http://127.0.0.1:1").unwrap();
        let signed_in = Event::SignedIn {
            profile: Box::new(profile),
            vault: Vault::default(),
            synced_at: None,
        };
        // Worker 1 is the sign-in worker NewSignIn started.
        daemon.input.send(event(id_of(&cli), 1, signed_in)).unwrap();
        cli.send(get("acc-2"));
        assert_eq!(denied(next(&rx)), "No such item");
        drop(app);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_account_signed_in_again_is_unlocked_for_the_others() {
        let (store, dir) = store_with_account("always");
        let daemon = Daemon::start_with(store, false);
        let (app, app_rx) = daemon.connect();
        app.send(Request::Subscribe);
        let (cli, rx) = daemon.connect();
        assert!(matches!(next(&rx), Message::Welcome { .. }));
        daemon
            .input
            .send(Input::Worker {
                worker: 0,
                origin: Some(id_of(&cli)),
                event: Event::SignedIn {
                    profile: Box::new(sample_profile()),
                    vault: Vault::default(),
                    synced_at: Some(7),
                },
            })
            .unwrap();
        assert!(matches!(
            next_reply(&rx),
            Message::Event {
                event: Event::SignedIn { .. },
                ..
            }
        ));
        loop {
            match app_rx.recv_timeout(Duration::from_secs(5)).unwrap() {
                Message::Event {
                    account,
                    event: Event::Unlocked { synced_at, .. },
                } => {
                    assert_eq!(account, "acc-1");
                    assert_eq!(synced_at, Some(7));
                    break;
                }
                Message::Event {
                    event: Event::Refreshed { .. },
                    ..
                } => panic!("the app must see the account unlocked"),
                _ => continue,
            }
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_client_that_goes_away_stops_its_security_key_wait() {
        let (store, dir) = temp_store();
        let daemon = Daemon::start_with(store, false);
        let (cli, rx) = daemon.connect();
        assert!(matches!(next(&rx), Message::Welcome { .. }));
        let cancel = Cancel::new();
        cli.command(
            "",
            Command::SignIn(Box::new(crate::worker::SignInRequest {
                server: Server::parse("http://127.0.0.1:1").unwrap(),
                email: "key@example.invalid".into(),
                password: Zeroizing::new("pw".into()),
                second: Some(Second::SecurityKey {
                    options: serde_json::json!({}),
                    remember: false,
                    cancel: cancel.clone(),
                }),
                new_device_code: None,
                device: None,
            })),
        );
        let _ = next_reply(&rx);
        assert!(!cancel.is_cancelled());
        drop(cli);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !cancel.is_cancelled() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(cancel.is_cancelled());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn separate_sign_ins_keep_one_device_for_a_while() {
        let mut devices = SignInDevices::default();
        let server = Server::parse("vault.example.org").unwrap();
        let sign_in = |email: &str, device: Option<Device>| {
            Command::SignIn(Box::new(crate::worker::SignInRequest {
                server: server.clone(),
                email: email.into(),
                password: Zeroizing::new("pw".into()),
                second: None,
                new_device_code: None,
                device,
            }))
        };
        let device_of = |command: &Command| match command {
            Command::SignIn(r) => r.device.clone().unwrap().identifier,
            Command::SendEmailCode { device, .. } => device.clone().unwrap().identifier,
            _ => unreachable!(),
        };
        let start = Instant::now();
        let mut first = sign_in("Sam@Example.invalid", None);
        devices.fill(&mut first, start);
        // Another run, emailing a code, then sending it: the same device.
        let mut email = Command::SendEmailCode {
            server: server.clone(),
            email: "sam@example.invalid".into(),
            password: Zeroizing::new("pw".into()),
            device: None,
        };
        devices.fill(&mut email, start + Duration::from_secs(300));
        assert_eq!(device_of(&email), device_of(&first));
        let mut again = sign_in("sam@example.invalid", None);
        devices.fill(&mut again, start + Duration::from_secs(600));
        assert_eq!(device_of(&again), device_of(&first));
        // Another email, or a device the client chose, is left alone.
        let mut other = sign_in("kim@example.invalid", None);
        devices.fill(&mut other, start + Duration::from_secs(600));
        assert_ne!(device_of(&other), device_of(&first));
        let chosen = Device::new();
        let mut own = sign_in("sam@example.invalid", Some(chosen.clone()));
        devices.fill(&mut own, start + Duration::from_secs(600));
        assert_eq!(device_of(&own), chosen.identifier);
        // Ten minutes unused, it is forgotten; so it is after signing in.
        let mut late = sign_in("sam@example.invalid", None);
        devices.fill(
            &mut late,
            start + Duration::from_secs(600) + SIGN_IN_DEVICE_KEPT,
        );
        assert_ne!(device_of(&late), device_of(&first));
        devices.forget(&server, "SAM@example.invalid");
        let mut after = sign_in("sam@example.invalid", None);
        devices.fill(&mut after, start + Duration::from_secs(1300));
        assert_ne!(device_of(&after), device_of(&late));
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

    /// A store in a folder of its own. Tests run in parallel, and the clock
    /// alone is no name: on macOS it ticks in microseconds, so two tests got
    /// the same folder and one removed it under the other.
    fn temp_store() -> (Arc<Store>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "hushjar-daemon-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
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

    /// A terminal approver connected and caught up (its SSH status came).
    fn approver(daemon: &Daemon) -> (Client, Receiver<Message>) {
        let (client, rx) = daemon.connect();
        assert!(matches!(next(&rx), Message::Welcome { .. }));
        client.send(Request::SubscribeApprover);
        assert!(matches!(next(&rx), Message::SshStatus(_)));
        (client, rx)
    }

    #[test]
    fn an_approver_answers_but_is_no_app() {
        let (store, dir) = store_with_account("every");
        let daemon = Daemon::start_with(store, false);
        let (approver, approver_rx) = approver(&daemon);
        // Not an app: a second app launch would not find a window to show.
        assert!(!daemon.app_running());
        let (cli, rx) = daemon.connect();
        assert!(matches!(
            next(&rx),
            Message::Welcome {
                app_running: false,
                ..
            }
        ));

        // The SSH agent's questions reach it, and it may answer them.
        let (prompt, answer) = Prompt::new("ssh wants a key");
        daemon.input.send(Input::Prompt(prompt)).unwrap();
        let (id, text) = ask_id(&approver_rx);
        assert_eq!(text, "ssh wants a key");
        approver.send(Request::Answer { id, allow: true });
        assert!(answer.recv().unwrap());
        assert!(matches!(next(&approver_rx), Message::AskDone { id: done } if done == id));

        // So do the command line's.
        cli.send(get("acc-1"));
        assert!(matches!(next(&rx), Message::Asking));
        let (id, text) = ask_id(&approver_rx);
        assert_eq!(text, "huja wants to read an item (someone@example.invalid)");
        approver.send(Request::Answer { id, allow: true });
        assert_eq!(denied(next(&rx)), "The account is locked");
        assert!(matches!(next(&approver_rx), Message::AskDone { .. }));

        // A request to show the app's window does not reach it; the
        // settings change after it does.
        cli.send(Request::Show);
        cli.send(Request::ChangeSetting(Setting::LockAfter(0)));
        assert!(matches!(next(&rx), Message::SettingsChanged));
        assert!(matches!(next(&approver_rx), Message::SettingsChanged));
        drop(cli);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_approver_gets_no_vaults() {
        let (store, dir) = store_with_account("always");
        let daemon = Daemon::start_with(store, false);
        let (app, app_rx) = daemon.connect();
        app.send(Request::Subscribe);
        assert!(matches!(next(&app_rx), Message::Welcome { .. }));
        let (_approver, approver_rx) = approver(&daemon);
        let mut vault = Vault::default();
        vault.items.push(Item::new(ItemKind::Login, None, None));
        daemon
            .input
            .send(Input::Worker {
                worker: 0,
                origin: None,
                event: Event::Unlocked {
                    vault,
                    synced_at: None,
                },
            })
            .unwrap();
        let unlocked = |rx: &Receiver<Message>| loop {
            if let Message::Event {
                event: Event::Unlocked { vault, .. },
                ..
            } = rx.recv_timeout(Duration::from_secs(5)).unwrap()
            {
                return vault.items.len();
            }
        };
        assert_eq!(unlocked(&app_rx), 1);
        assert_eq!(unlocked(&approver_rx), 0);
        // Nor when it catches up with an account unlocked before.
        let (late, late_rx) = daemon.connect();
        late.send(Request::SubscribeApprover);
        assert_eq!(unlocked(&late_rx), 0);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_approver_is_held_to_the_command_line_rules() {
        let (store, dir) = store_with_account("every");
        let daemon = Daemon::start_with(store.clone(), false);
        let (approver, rx) = approver(&daemon);
        // Alone, it cannot agree to its own requests: they are turned down
        // as they are without the app.
        approver.send(Request::ChangeSetting(Setting::CliAsk(AskMode::Always)));
        assert_eq!(denied(next(&rx)), CLI_SETTING_NO_APP);
        approver.send(get("acc-1"));
        assert_eq!(denied(next(&rx)), CLI_NO_APP);
        assert_eq!(cli_ask(&store), AskMode::EveryTime);

        // With the app, the app is asked and the approver is not.
        let (app, app_rx) = daemon.connect();
        app.send(Request::Subscribe);
        approver.send(Request::ChangeSetting(Setting::CliAsk(AskMode::Always)));
        assert!(matches!(next(&rx), Message::Asking));
        let (id, _) = ask_id(&app_rx);
        // Its own answer does not count.
        approver.send(Request::Answer { id, allow: true });
        app.send(Request::Answer { id, allow: false });
        loop {
            match next(&rx) {
                Message::AskDone { .. } => continue,
                Message::Ask { .. } => panic!("the approver was asked about its own request"),
                message => {
                    assert_eq!(denied(message), CLI_REFUSED);
                    break;
                }
            }
        }
        assert_eq!(cli_ask(&store), AskMode::EveryTime);

        // A master password typed into it vouches, as for huja unlock.
        approver.command(
            "acc-1",
            Command::Unlock {
                password: Zeroizing::new("typed".into()),
            },
        );
        daemon
            .input
            .send(Input::Worker {
                worker: 0,
                origin: Some(id_of(&approver)),
                event: Event::Unlocked {
                    vault: Vault::default(),
                    synced_at: None,
                },
            })
            .unwrap();
        approver.send(Request::ChangeSetting(Setting::CliAsk(AskMode::Always)));
        assert!(matches!(next(&rx), Message::SettingsChanged));
        assert_eq!(cli_ask(&store), AskMode::Always);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_last_answerer_leaving_refuses_the_questions() {
        let (store, dir) = store_with_account("every");
        let daemon = Daemon::start_with(store, false);
        let (app, app_rx) = daemon.connect();
        app.send(Request::Subscribe);
        let (approver_a, rx_a) = approver(&daemon);
        let (prompt, answer) = Prompt::new("ssh wants a key");
        daemon.input.send(Input::Prompt(prompt)).unwrap();
        let (id, _) = ask_id(&rx_a);
        // The app is still there to answer.
        drop(approver_a);
        drop(rx_a);
        let (other_id, _) = ask_id(&app_rx);
        assert_eq!(other_id, id);
        app.send(Request::Answer { id, allow: true });
        assert!(answer.recv().unwrap());

        // With only an approver, its leaving refuses what waits.
        drop(app);
        drop(app_rx);
        let (approver_b, rx_b) = approver(&daemon);
        let (prompt, answer) = Prompt::new("again");
        daemon.input.send(Input::Prompt(prompt)).unwrap();
        ask_id(&rx_b);
        drop(approver_b);
        assert!(!answer.recv().unwrap());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_idle_lock_ignores_approvers() {
        let (store, dir) = store_with_account("always");
        // The shortest lock time (a minute): an Instant cannot go back far
        // on a computer that has just started (Windows counts from boot).
        store
            .write_settings(&serde_json::json!({"prefs": {"lock_after": 0}}))
            .unwrap();
        let idle = || {
            Instant::now()
                .checked_sub(Duration::from_secs(61))
                .expect("up for over a minute")
        };
        let (input, inputs) = channel();
        let mut dispatcher = Dispatcher::new(store, input, false);
        let locked = |inputs: &Receiver<Input>, wait: Duration| {
            let deadline = Instant::now() + wait;
            while let Ok(input) =
                inputs.recv_timeout(deadline.saturating_duration_since(Instant::now()))
            {
                if let Input::Worker {
                    event: Event::Locked,
                    ..
                } = input
                {
                    return true;
                }
            }
            false
        };
        let (outbox, _approver_rx) = channel();
        dispatcher.connect(7, outbox, None);
        dispatcher.handle(7, Request::SubscribeApprover);
        dispatcher.accounts[0].known.vault = Some(Vault::default());
        dispatcher.last_use = idle();
        dispatcher.lock_when_idle();
        assert!(locked(&inputs, Duration::from_secs(5)));

        // An app holds it off: the app locks.
        let (outbox, _app_rx) = channel();
        dispatcher.connect(8, outbox, None);
        dispatcher.handle(8, Request::Subscribe);
        dispatcher.last_use = idle();
        dispatcher.lock_when_idle();
        assert!(!locked(&inputs, Duration::from_millis(500)));
        let _ = std::fs::remove_dir_all(dir);
    }
}
