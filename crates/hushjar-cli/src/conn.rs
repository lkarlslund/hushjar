//! The connection to the daemon, starting it when needed, and running it.
//!
//! `huja` never subscribes, but for `huja configure`, which subscribes as a
//! terminal approver: the daemon sends it only the answers to its own
//! requests (and the approver the accounts' state and the questions),
//! without vaults.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use hushjar_core::store::Store;
use hushjar_core::vault::Item;
use hushjar_daemon::daemon::{
    AccountInfo, Client, CollectionSummary, Daemon, FolderSummary, IdAlias, ItemSummary, Message,
    OrganizationSummary, Request,
};
use hushjar_daemon::settings::Setting;
use hushjar_daemon::ssh;
use hushjar_daemon::transport::{self, ConnectError, Replace};
use hushjar_daemon::worker::{Command, Event};

use crate::Error;

/// How long an unlock, sync, save or trash may take.
pub const SLOW: Duration = Duration::from_secs(60);
/// How long a question the daemon answers from memory may take.
pub(crate) const QUICK: Duration = Duration::from_secs(15);
/// How long a new daemon has to start listening.
const STARTUP: Duration = Duration::from_secs(5);

/// Ends the error when an app of another version runs.
pub const RESTART_APP: &str = "quit the Hushjar app and start it again to use this huja";

/// Says that a daemon of another version stopped to make way.
const GONE: &str = "the Hushjar daemon of another version stopped";

/// Stops whatever daemon runs, of any version. False when none did.
pub fn stop_any(socket: &Path) -> bool {
    match Conn::open_replacing(socket, Replace::Always) {
        Ok(conn) => {
            conn.shutdown();
            true
        }
        Err(e) => matches!(e, Error::Msg(m) if m == GONE),
    }
}

/// The data folder and the daemon's socket for it.
pub fn locate() -> Result<(PathBuf, PathBuf), Error> {
    let (root, default) = transport::data_root()
        .ok_or_else(|| Error::msg("cannot find Hushjar's data folder; set HUSHJAR_DATA_DIR"))?;
    let socket = transport::socket_path(&root, default).ok_or_else(|| {
        Error::msg("no place for the daemon's socket; set XDG_RUNTIME_DIR or HUSHJAR_DAEMON_SOCKET")
    })?;
    Ok((root, socket))
}

/// Opens the account store in `root`.
pub fn open_store(root: PathBuf) -> std::io::Result<Arc<Store>> {
    let mut store = Store::open(root)?;
    if let Some(keyring) = hushjar_daemon::keyring::system() {
        store = store.with_keyring(keyring);
    }
    Ok(Arc::new(store))
}

/// `huja daemon`: serves the data folder until a client stops it.
pub fn run_daemon() -> Result<(), Error> {
    let (root, socket) = locate()?;
    match Conn::open_replacing(&socket, Replace::Headless) {
        // Not a failure: a service manager may start this beside a daemon
        // that `huja` or the app started, and must not restart it for that.
        Ok(_) => {
            eprintln!("huja: a Hushjar daemon is already running");
            return Ok(());
        }
        Err(e) if e.is_other_version() => return Err(e),
        Err(_) => {}
    }
    let store =
        open_store(root).map_err(|e| Error::msg(format!("cannot open the data folder: {e}")))?;
    let daemon = Daemon::start(store);
    let listener = transport::listen(&daemon, &socket)
        .map_err(|e| Error::msg(format!("cannot listen on {}: {e}", socket.display())))?;
    daemon.wait();
    drop(listener);
    Ok(())
}

/// Starts `huja daemon` in the background, detached from this terminal.
fn spawn_daemon() -> Result<(), Error> {
    let exe = std::env::current_exe()
        .map_err(|e| Error::msg(format!("cannot find the huja program: {e}")))?;
    let mut command = std::process::Command::new(exe);
    command
        .arg("daemon")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW);
    }
    command
        .spawn()
        .map_err(|e| Error::msg(format!("cannot start the Hushjar daemon: {e}")))?;
    Ok(())
}

/// What the daemon lists of the unlocked accounts.
pub struct Listing {
    /// Those in the trash too.
    pub items: Vec<ItemSummary>,
    pub folders: Vec<FolderSummary>,
    pub organizations: Vec<OrganizationSummary>,
    pub collections: Vec<CollectionSummary>,
    /// Local IDs of items created here and the server IDs that replaced
    /// them on upload.
    pub aliases: Vec<IdAlias>,
}

impl Listing {
    /// The server ID that replaced the local ID `id` of an item of
    /// `account`, if it was replaced.
    pub fn replaced(&self, account: &str, id: &str) -> Option<&str> {
        self.aliases
            .iter()
            .find(|a| a.account == account && a.local == id)
            .map(|a| a.server.as_str())
    }
}

/// A connection that has had its welcome.
pub struct Conn {
    client: Client,
    messages: Receiver<Message>,
    pub accounts: Vec<AccountInfo>,
}

impl Conn {
    /// Connects to a running daemon.
    pub fn open(socket: &Path) -> Result<Conn, Error> {
        Self::open_replacing(socket, Replace::Never)
    }

    /// Connects; a daemon of another version does what `replace` says.
    /// When it stops to make way, this waits until it is gone and reports
    /// [`Gone`] so the caller can start the new one.
    fn open_replacing(socket: &Path, replace: Replace) -> Result<Conn, Error> {
        let (client, messages) = match transport::connect(socket, replace) {
            Ok(connection) => connection,
            Err(ConnectError::OtherVersion { stopping: true, .. }) => {
                transport::wait_gone(socket);
                return Err(Error::msg(GONE));
            }
            Err(e @ ConnectError::OtherVersion { .. }) => {
                return Err(Error::msg(format!("{e}; {RESTART_APP}")));
            }
            Err(e) => return Err(Error::msg(format!("no Hushjar daemon is running: {e}"))),
        };
        let deadline = Instant::now() + QUICK;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match messages.recv_timeout(left) {
                Ok(Message::Welcome { accounts, .. }) => {
                    return Ok(Conn {
                        client,
                        messages,
                        accounts,
                    });
                }
                Ok(_) => continue,
                Err(_) => return Err(Error::msg("the Hushjar daemon did not answer")),
            }
        }
    }

    /// Connects, starting the daemon first when none answers. A daemon of
    /// another version without an app (an upgrade happened) is replaced.
    pub fn open_or_start(socket: &Path) -> Result<Conn, Error> {
        match Conn::open_replacing(socket, Replace::Headless) {
            Ok(conn) => return Ok(conn),
            Err(e) if e.is_other_version() => return Err(e),
            Err(_) => {}
        }
        spawn_daemon()?;
        let deadline = Instant::now() + STARTUP;
        loop {
            std::thread::sleep(Duration::from_millis(50));
            match Conn::open(socket) {
                Ok(conn) => return Ok(conn),
                Err(_) if Instant::now() < deadline => {}
                Err(_) => return Err(Error::msg("the Hushjar daemon did not start")),
            }
        }
    }

    pub fn send(&self, request: Request) {
        self.client.send(request);
    }

    /// The client, its messages and the accounts the welcome listed, for a
    /// client that reads the messages itself (`huja configure`).
    pub fn into_parts(self) -> (Client, Receiver<Message>, Vec<AccountInfo>) {
        (self.client, self.messages, self.accounts)
    }

    pub fn command(&self, account: &str, command: Command) {
        self.client.command(account, command);
    }

    /// The next message, within `deadline`. Ending messages become errors.
    /// The next message before `deadline`. While the app asks the user
    /// about this client's request, the deadline waits for the answer.
    pub(crate) fn next(&self, deadline: &mut Instant, what: &str) -> Result<Message, Error> {
        let left = deadline.saturating_duration_since(Instant::now());
        match self.messages.recv_timeout(left) {
            Ok(Message::Asking) => {
                eprintln!("huja: waiting for your OK in Hushjar's window or huja configure");
                *deadline = (*deadline).max(Instant::now() + ssh::PROMPT_TIMEOUT + QUICK);
                self.next(deadline, what)
            }
            Ok(Message::Closing) => Err(Error::msg("the Hushjar daemon stopped")),
            Ok(Message::Denied { message }) => Err(Error::msg(message)),
            Ok(message) => Ok(message),
            Err(RecvTimeoutError::Timeout) => Err(Error::msg(format!(
                "timed out waiting for the daemon to {what}"
            ))),
            Err(RecvTimeoutError::Disconnected) => {
                Err(Error::msg("lost the connection to the Hushjar daemon"))
            }
        }
    }

    /// Everything the daemon lists of the unlocked accounts: items (those
    /// in the trash too, see [`ItemSummary::deleted`]), folders,
    /// organisations and collections.
    pub fn listing(&self) -> Result<Listing, Error> {
        self.send(Request::List);
        let mut deadline = Instant::now() + QUICK;
        loop {
            if let Message::Items {
                items,
                folders,
                organizations,
                collections,
                aliases,
            } = self.next(&mut deadline, "list the items")?
            {
                return Ok(Listing {
                    items,
                    folders,
                    organizations,
                    collections,
                    aliases,
                });
            }
        }
    }

    /// Changes a setting; the app may have to agree first.
    pub fn change_setting(&self, setting: Setting) -> Result<(), Error> {
        self.send(Request::ChangeSetting(setting));
        let mut deadline = Instant::now() + QUICK;
        loop {
            if let Message::SettingsChanged = self.next(&mut deadline, "change the setting")? {
                return Ok(());
            }
        }
    }

    /// One item with its secrets.
    pub fn get(&self, account: &str, id: &str) -> Result<Box<Item>, Error> {
        self.send(Request::Get {
            account: account.to_string(),
            id: id.to_string(),
        });
        let mut deadline = Instant::now() + QUICK;
        loop {
            if let Message::Item { item, .. } = self.next(&mut deadline, "fetch the item")? {
                return Ok(item);
            }
        }
    }

    /// Waits for the event about `account` that `decide` turns into an
    /// answer; it returns `None` for events to pass over.
    pub fn wait<T>(
        &self,
        account: &str,
        timeout: Duration,
        what: &str,
        mut decide: impl FnMut(Event) -> Option<Result<T, Error>>,
    ) -> Result<T, Error> {
        let mut deadline = Instant::now() + timeout;
        loop {
            if let Message::Event { account: a, event } = self.next(&mut deadline, what)?
                && a == account
                && let Some(answer) = decide(event)
            {
                return answer;
            }
        }
    }

    /// Stops the daemon and waits until it says so.
    pub fn shutdown(self) {
        self.send(Request::Shutdown);
        let mut deadline = Instant::now() + STARTUP;
        while Instant::now() < deadline {
            match self.next(&mut deadline, "stop") {
                Ok(_) => {}
                Err(_) => break,
            }
        }
    }
}
