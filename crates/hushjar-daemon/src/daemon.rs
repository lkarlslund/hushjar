//! The daemon core: the accounts and their workers, the connected clients,
//! and which client hears about which event.
//!
//! One dispatcher thread owns all of it; clients and workers talk to it
//! over one channel, so there are no locks. Clients in the same process
//! get the messages as they are; the socket server (a later layer) turns
//! them into frames.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};

use hushjar_core::api::TwoFactorProvider;
use hushjar_core::policy::Policies;
use hushjar_core::store::{Profile, Store};
use hushjar_core::vault::Vault;

use crate::worker::{Command, Event, Origin, Worker};

/// The daemon's number for a connected client.
pub type ClientId = u64;

/// What a client asks of the daemon.
pub enum Request {
    /// A command for an account's worker. The empty account is this
    /// client's sign-in worker, for adding an account.
    Account { account: String, command: Command },
    /// Starts a fresh sign-in worker for this client, replacing any it had.
    NewSignIn,
    /// Stops the daemon. Its accounts go with it, locked.
    Shutdown,
}

/// What the daemon tells a client. Most messages are events, so boxing
/// them would only add an allocation each.
#[allow(clippy::large_enum_variant)]
pub enum Message {
    /// The first message on every connection: the accounts there are, in
    /// order. Their state follows as replayed [`Message::Event`]s.
    Welcome { accounts: Vec<Profile> },
    /// Something happened to an account (the empty account is this
    /// client's sign-in worker).
    Event { account: String, event: Event },
    /// Another client added an account. Its state follows as events.
    AccountAdded { profile: Box<Profile> },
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

struct Dispatcher {
    store: Arc<Store>,
    input: Sender<Input>,
    next_worker: u64,
    accounts: Vec<AccountEntry>,
    clients: HashMap<ClientId, Sender<Message>>,
    /// Each client's sign-in worker and its number.
    sign_ins: HashMap<ClientId, (u64, Worker)>,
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
    }

    /// Sends a client an account's profile, or the welcome, then the
    /// events that bring it up to date.
    fn introduce(&mut self, client: ClientId, account: usize) {
        let entry = &self.accounts[account];
        let id = entry.profile.id.clone();
        for event in entry.known.replay() {
            self.send(
                client,
                Message::Event {
                    account: id.clone(),
                    event,
                },
            );
        }
    }

    fn connect(&mut self, client: ClientId, outbox: Sender<Message>) {
        self.clients.insert(client, outbox);
        let accounts = self.accounts.iter().map(|a| a.profile.clone()).collect();
        self.send(client, Message::Welcome { accounts });
        for index in 0..self.accounts.len() {
            self.introduce(client, index);
        }
    }

    /// Returns false when the daemon should stop.
    fn request(&mut self, client: ClientId, request: Request) -> bool {
        match request {
            Request::Account { account, command } => {
                if account.is_empty() {
                    if !self.sign_ins.contains_key(&client) {
                        let worker = self.spawn_worker(None);
                        self.sign_ins.insert(client, worker);
                    }
                    if let Some((_, worker)) = self.sign_ins.get(&client) {
                        worker.send_from(Some(client), command);
                    }
                } else if let Some(entry) = self.accounts.iter().find(|a| a.profile.id == account)
                {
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
            self.send(
                client,
                Message::Event {
                    account: String::new(),
                    event,
                },
            );
            return;
        }
        let Some(index) = self.accounts.iter().position(|a| a.worker_id == worker) else {
            return;
        };
        self.accounts[index].known.learn(&event);
        let account = self.accounts[index].profile.id.clone();
        if matches!(event, Event::Removed) {
            self.accounts.remove(index);
        }
        let clients: Vec<ClientId> = self.clients.keys().copied().collect();
        let to_origin = origin.filter(|c| self.clients.contains_key(c));
        match (route(&event), to_origin) {
            (Route::All, _) | (_, None) => {
                for client in clients {
                    self.send(
                        client,
                        Message::Event {
                            account: account.clone(),
                            event: event.clone(),
                        },
                    );
                }
            }
            (Route::Origin, Some(origin)) => self.send(origin, Message::Event { account, event }),
            (Route::OriginElseRefresh, Some(origin)) => {
                if let Some(vault) = vault_of(&event) {
                    for client in clients.into_iter().filter(|c| *c != origin) {
                        self.send(
                            client,
                            Message::Event {
                                account: account.clone(),
                                event: Event::Refreshed {
                                    vault: vault.clone(),
                                },
                            },
                        );
                    }
                }
                self.send(origin, Message::Event { account, event });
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
        let index = match self.accounts.iter().position(|a| a.profile.id == profile.id) {
            Some(index) => {
                self.accounts[index] = entry;
                index
            }
            None => {
                self.accounts.push(entry);
                self.accounts.len() - 1
            }
        };
        let others: Vec<ClientId> = self.clients.keys().copied().filter(|c| *c != client).collect();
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

    fn run(mut self, inputs: Receiver<Input>) {
        while let Ok(input) = inputs.recv() {
            match input {
                Input::Connect { client, outbox } => self.connect(client, outbox),
                Input::Disconnect { client } => self.disconnect(client),
                Input::Request { client, request } => {
                    if !self.request(client, request) {
                        break;
                    }
                }
                Input::Worker {
                    worker,
                    origin,
                    event,
                } => self.worker_event(worker, origin, event),
            }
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
}

impl Daemon {
    /// Starts a worker for every account in `store` and the dispatcher.
    pub fn start(store: Arc<Store>) -> Daemon {
        let (input, inputs) = channel();
        let mut dispatcher = Dispatcher {
            store: store.clone(),
            input: input.clone(),
            next_worker: 0,
            accounts: Vec::new(),
            clients: HashMap::new(),
            sign_ins: HashMap::new(),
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
        std::thread::Builder::new()
            .name("hushjar-daemon".into())
            .spawn(move || dispatcher.run(inputs))
            .expect("start the daemon");
        Daemon {
            input,
            next_client: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Connects a client in this process. The first message is
    /// [`Message::Welcome`].
    pub fn connect(&self) -> (Client, Receiver<Message>) {
        let id = self.next_client.fetch_add(1, Ordering::Relaxed);
        let (outbox, messages) = channel();
        let _ = self.input.send(Input::Connect { client: id, outbox });
        let client = Client {
            inner: Arc::new(ClientInner {
                id,
                input: self.input.clone(),
            }),
        };
        (client, messages)
    }
}

struct ClientInner {
    id: ClientId,
    input: Sender<Input>,
}

impl Drop for ClientInner {
    fn drop(&mut self) {
        let _ = self.input.send(Input::Disconnect { client: self.id });
    }
}

/// A client's handle for sending requests. Clones share the connection,
/// which closes when the last one is dropped.
#[derive(Clone)]
pub struct Client {
    inner: Arc<ClientInner>,
}

impl Client {
    pub fn send(&self, request: Request) {
        let _ = self.inner.input.send(Input::Request {
            client: self.inner.id,
            request,
        });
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
        assert!(known.replay().iter().all(|e| !matches!(e, Event::Unlocked { .. })));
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
        let daemon = Daemon::start(store);
        let (a, a_rx) = daemon.connect();
        let (_b, b_rx) = daemon.connect();
        assert!(matches!(a_rx.recv().unwrap(), Message::Welcome { accounts } if accounts.is_empty()));
        assert!(matches!(b_rx.recv().unwrap(), Message::Welcome { .. }));
        // A command for an account that is not there fails for that client only.
        a.command("nobody", Command::Sync);
        assert!(matches!(
            a_rx.recv().unwrap(),
            Message::Event { event: Event::Failed { .. }, .. }
        ));
        a.send(Request::Shutdown);
        assert!(matches!(a_rx.recv().unwrap(), Message::Closing));
        assert!(matches!(b_rx.recv().unwrap(), Message::Closing));
        let _ = std::fs::remove_dir_all(dir);
    }
}
