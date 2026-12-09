//! The daemon's socket: a Unix socket in a private folder on Linux and
//! macOS, a named pipe open to its owner only on Windows.
//!
//! Each message is a frame: its length as four bytes (big-endian), then the
//! message as JSON. Frames carry decrypted secrets, so their buffers are
//! wiped after use.
//!
//! The daemon, the app and `huja` must be the same version: the messages
//! change between versions without notice. So every connection starts with
//! a handshake whose three frames ([`Hello`], [`Greeting`], [`Verdict`])
//! never change. A client that finds another version can ask the daemon to
//! stop, so that the new version can take its place (see [`Replace`]).

use std::io::{self, ErrorKind};
#[cfg(unix)]
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::Receiver;
#[cfg(unix)]
use std::sync::mpsc::Sender;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::daemon::{Client, Daemon, Message, Request};

/// The largest frame either side accepts.
const MAX_FRAME: usize = 256 << 20;

/// Encodes one frame.
fn encode<T: Serialize>(value: &T) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut frame = Zeroizing::new(vec![0u8; 4]);
    serde_json::to_writer(&mut *frame, value).map_err(io::Error::other)?;
    let len = u32::try_from(frame.len() - 4)
        .ok()
        .filter(|&len| len as usize <= MAX_FRAME)
        .ok_or_else(|| io::Error::other("message too large"))?;
    frame[..4].copy_from_slice(&len.to_be_bytes());
    Ok(frame)
}

/// Collects bytes as they arrive and hands out whole frames.
#[derive(Default)]
struct Frames {
    buf: Zeroizing<Vec<u8>>,
}

impl Frames {
    fn feed(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    fn next<T: DeserializeOwned>(&mut self) -> io::Result<Option<T>> {
        if self.buf.len() < 4 {
            return Ok(None);
        }
        let len = u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize;
        if len > MAX_FRAME {
            return Err(io::Error::new(ErrorKind::InvalidData, "frame too large"));
        }
        if self.buf.len() < 4 + len {
            return Ok(None);
        }
        let value = serde_json::from_slice(&self.buf[4..4 + len])
            .map_err(|e| io::Error::new(ErrorKind::InvalidData, e));
        // Wipe the frame before dropping it from the buffer.
        self.buf[..4 + len].fill(0);
        self.buf.drain(..4 + len);
        value.map(Some)
    }
}

/// The daemon's first frame. Never change it.
#[derive(Serialize, Deserialize)]
struct Hello {
    hushjar: String,
}

/// The client's answer to [`Hello`]. Never change it.
#[derive(Serialize, Deserialize)]
struct Greeting {
    hushjar: String,
    #[serde(default)]
    replace: Replace,
}

/// The daemon's last handshake frame. Never change it.
#[derive(Serialize, Deserialize)]
struct Verdict {
    same: bool,
    #[serde(default)]
    stopping: bool,
}

/// What a daemon of another version should do when a client connects.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Replace {
    /// Keep running; the client gives up.
    #[default]
    Never,
    /// Stop unless an app is connected (`huja`: a background daemon of the
    /// old version goes, an old app stays open).
    Headless,
    /// Stop, closing an old app (a newly started app takes over).
    Always,
}

/// Why connecting failed.
#[derive(Debug)]
pub enum ConnectError {
    Io(io::Error),
    /// The daemon is another version. `stopping`: it is on its way out, so
    /// a new one can start once its socket is gone.
    OtherVersion {
        version: String,
        stopping: bool,
    },
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConnectError::Io(e) => e.fmt(f),
            ConnectError::OtherVersion { version, .. } => write!(
                f,
                "Hushjar {version} is running, and this is {}",
                hushjar_core::VERSION
            ),
        }
    }
}

impl std::error::Error for ConnectError {}

impl From<io::Error> for ConnectError {
    fn from(e: io::Error) -> Self {
        ConnectError::Io(e)
    }
}

/// How long either side waits for a handshake frame.
const HANDSHAKE_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

fn parse<T: DeserializeOwned>(value: serde_json::Value) -> io::Result<T> {
    serde_json::from_value(value).map_err(|e| io::Error::new(ErrorKind::InvalidData, e))
}

/// The daemon's side of the handshake. True when the versions match and
/// the connection goes on.
fn greet_client(
    daemon: &Daemon,
    send: &mut dyn FnMut(&[u8]) -> io::Result<()>,
    recv: &mut dyn FnMut() -> io::Result<serde_json::Value>,
) -> io::Result<bool> {
    send(&encode(&Hello {
        hushjar: hushjar_core::VERSION.into(),
    })?)?;
    let greeting: Greeting = parse(recv()?)?;
    if greeting.hushjar == hushjar_core::VERSION {
        send(&encode(&Verdict {
            same: true,
            stopping: false,
        })?)?;
        return Ok(true);
    }
    let stopping = match greeting.replace {
        Replace::Always => true,
        Replace::Headless => !daemon.app_running(),
        Replace::Never => false,
    };
    send(&encode(&Verdict {
        same: false,
        stopping,
    })?)?;
    if stopping {
        daemon.stop();
    }
    Ok(false)
}

/// The client's side of the handshake.
fn greet_daemon(
    replace: Replace,
    send: &mut dyn FnMut(&[u8]) -> io::Result<()>,
    recv: &mut dyn FnMut() -> io::Result<serde_json::Value>,
) -> Result<(), ConnectError> {
    let hello: Hello = parse(recv()?)?;
    send(&encode(&Greeting {
        hushjar: hushjar_core::VERSION.into(),
        replace,
    })?)?;
    let verdict: Verdict = parse(recv()?)?;
    if verdict.same {
        Ok(())
    } else {
        Err(ConnectError::OtherVersion {
            version: hello.hushjar,
            stopping: verdict.stopping,
        })
    }
}

/// Waits until nothing answers on `path` any more (a daemon asked to make
/// way is going), for up to ten seconds.
pub fn wait_gone(path: &Path) {
    let deadline = std::time::Instant::now() + HANDSHAKE_WAIT;
    while std::time::Instant::now() < deadline && imp::answers(path) {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// Reads one frame, blocking.
#[cfg(unix)]
fn read_frame<T: DeserializeOwned>(stream: &mut impl Read, frames: &mut Frames) -> io::Result<T> {
    let mut chunk = Zeroizing::new([0u8; 16 * 1024]);
    loop {
        if let Some(value) = frames.next()? {
            return Ok(value);
        }
        match stream.read(&mut *chunk) {
            Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
            Ok(n) => frames.feed(&chunk[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// A short, stable name for a data folder, so that daemons for different
/// folders (a test folder next to the real one) use different sockets.
fn folder_tag(root: &Path) -> String {
    // FNV-1a: stable across runs and Rust versions, unlike DefaultHasher.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in root.as_os_str().as_encoded_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{hash:016x}")
}

/// Where the daemon for the data folder `root` listens. `default` says
/// whether `root` is the platform's usual data folder, whose daemon gets the
/// plain name. `HUSHJAR_DAEMON_SOCKET` replaces the whole path.
pub fn socket_path(root: &Path, default: bool) -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("HUSHJAR_DAEMON_SOCKET").filter(|p| !p.is_empty()) {
        return Some(PathBuf::from(path));
    }
    let name = if default {
        "daemon".to_string()
    } else {
        format!("daemon-{}", folder_tag(root))
    };
    imp::socket_path(&name)
}

/// The data folder: `HUSHJAR_DATA_DIR`, or the platform's usual one. The
/// flag says whether it is the usual one.
pub fn data_root() -> Option<(PathBuf, bool)> {
    match std::env::var_os("HUSHJAR_DATA_DIR").filter(|d| !d.is_empty()) {
        Some(dir) => {
            let dir = PathBuf::from(dir);
            let default = hushjar_core::store::default_root().is_some_and(|d| d == dir);
            Some((dir, default))
        }
        None => hushjar_core::store::default_root().map(|d| (d, true)),
    }
}

/// Connects to the daemon at `path`. The first message is the welcome. A
/// daemon of another version does what `replace` asks and the connection
/// fails with [`ConnectError::OtherVersion`].
pub fn connect(path: &Path, replace: Replace) -> Result<(Client, Receiver<Message>), ConnectError> {
    imp::connect(path, replace)
}

/// Serves `daemon` on `path` until the process ends or the returned value
/// is dropped (which stops accepting and removes the socket).
pub fn listen(daemon: &Daemon, path: &Path) -> io::Result<Listener> {
    imp::listen(daemon.clone(), path)
}

pub use imp::Listener;

/// Hands requests from a reader to the daemon, until the connection ends.
#[cfg(unix)]
fn serve_requests(mut stream: impl Read, mut frames: Frames, client: Client) {
    while let Ok(request) = read_frame::<Request>(&mut stream, &mut frames) {
        client.send(request);
    }
}

/// Writes the daemon's messages to a writer, until either side ends.
#[cfg(unix)]
fn serve_messages(mut stream: impl Write, messages: Receiver<Message>) {
    while let Ok(message) = messages.recv() {
        let closing = matches!(message, Message::Closing);
        let sent = encode(&message).and_then(|frame| stream.write_all(&frame));
        if sent.is_err() || closing {
            break;
        }
    }
}

/// The client side: hands the daemon's messages from a reader to `tx`.
#[cfg(unix)]
fn read_messages(mut stream: impl Read, mut frames: Frames, tx: Sender<Message>) {
    while let Ok(message) = read_frame::<Message>(&mut stream, &mut frames) {
        if tx.send(message).is_err() {
            break;
        }
    }
}

#[cfg(unix)]
mod imp {
    use std::fs::{self, DirBuilder};
    use std::io::{self, ErrorKind};
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::mpsc::{Receiver, channel};

    use super::*;

    pub fn socket_path(name: &str) -> Option<PathBuf> {
        let absolute = |var: &str| {
            std::env::var_os(var)
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
        };
        let base = absolute("XDG_RUNTIME_DIR").or_else(|| absolute("TMPDIR"))?;
        Some(base.join("hushjar").join(format!("{name}.sock")))
    }

    fn uid() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    /// Creates the socket's folder (mode 0700), or checks that it is a real
    /// folder of ours that nobody else can enter.
    fn prepare_directory(dir: &Path) -> io::Result<()> {
        if fs::symlink_metadata(dir).is_err() {
            DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        }
        let meta = fs::symlink_metadata(dir)?;
        if !meta.file_type().is_dir() || meta.uid() != uid() || meta.mode() & 0o077 != 0 {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                format!("{} must be a folder only you can open", dir.display()),
            ));
        }
        Ok(())
    }

    /// Whether the peer runs as this user. Elsewhere than Linux the private
    /// folder is the only check.
    fn same_user(stream: &UnixStream) -> bool {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            rustix::net::sockopt::socket_peercred(stream).is_ok_and(|c| c.uid.as_raw() == uid())
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = stream;
            true
        }
    }

    /// The peer's process, where the system says.
    fn peer_pid(stream: &UnixStream) -> Option<u32> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            rustix::net::sockopt::socket_peercred(stream)
                .ok()
                .and_then(|c| u32::try_from(rustix::process::Pid::as_raw(Some(c.pid))).ok())
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = stream;
            None
        }
    }

    pub struct Listener {
        path: PathBuf,
        id: (u64, u64),
    }

    impl Drop for Listener {
        fn drop(&mut self) {
            // Only our own socket: another daemon may have replaced it.
            if let Ok(meta) = fs::symlink_metadata(&self.path)
                && (meta.dev(), meta.ino()) == self.id
            {
                let _ = fs::remove_file(&self.path);
            }
        }
    }

    pub fn listen(daemon: Daemon, path: &Path) -> io::Result<Listener> {
        let dir = path
            .parent()
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "no folder for the socket"))?;
        prepare_directory(dir)?;
        if let Ok(meta) = fs::symlink_metadata(path) {
            if !meta.file_type().is_socket() || meta.uid() != uid() {
                return Err(io::Error::new(
                    ErrorKind::AlreadyExists,
                    format!("{} is in the way", path.display()),
                ));
            }
            match UnixStream::connect(path) {
                Ok(_) => {
                    return Err(io::Error::new(
                        ErrorKind::AddrInUse,
                        "a Hushjar daemon is already running",
                    ));
                }
                Err(_) => fs::remove_file(path)?,
            }
        }
        let listener = UnixListener::bind(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        let meta = fs::symlink_metadata(path)?;
        std::thread::Builder::new()
            .name("hushjar-daemon-accept".into())
            .spawn(move || {
                for stream in listener.incoming() {
                    let Ok(stream) = stream else { continue };
                    if !same_user(&stream) {
                        continue;
                    }
                    let daemon = daemon.clone();
                    let _ = std::thread::Builder::new()
                        .name("hushjar-daemon-in".into())
                        .spawn(move || serve(&daemon, stream));
                }
            })?;
        Ok(Listener {
            path: path.to_path_buf(),
            id: (meta.dev(), meta.ino()),
        })
    }

    /// One connection on the daemon's side: the handshake, then requests
    /// in this thread and messages in another.
    fn serve(daemon: &Daemon, stream: UnixStream) {
        let Ok(mut writer) = stream.try_clone() else {
            return;
        };
        let mut reader = stream;
        let mut frames = Frames::default();
        let _ = reader.set_read_timeout(Some(HANDSHAKE_WAIT));
        let same = greet_client(daemon, &mut |frame| writer.write_all(frame), &mut || {
            read_frame(&mut reader, &mut frames)
        });
        if !matches!(same, Ok(true)) || reader.set_read_timeout(None).is_err() {
            return;
        }
        let (client, messages) = daemon.connect_from(peer_pid(&reader));
        let _ = std::thread::Builder::new()
            .name("hushjar-daemon-out".into())
            .spawn(move || serve_messages(writer, messages));
        serve_requests(reader, frames, client);
    }

    pub fn answers(path: &Path) -> bool {
        UnixStream::connect(path).is_ok()
    }

    pub fn connect(
        path: &Path,
        replace: Replace,
    ) -> Result<(Client, Receiver<Message>), ConnectError> {
        let mut stream = UnixStream::connect(path)?;
        let mut reader = stream.try_clone()?;
        let mut frames = Frames::default();
        reader.set_read_timeout(Some(HANDSHAKE_WAIT))?;
        greet_daemon(replace, &mut |frame| stream.write_all(frame), &mut || {
            read_frame(&mut reader, &mut frames)
        })?;
        reader.set_read_timeout(None)?;
        let (tx, rx) = channel();
        std::thread::Builder::new()
            .name("hushjar-daemon-client".into())
            .spawn(move || read_messages(reader, frames, tx))?;
        let writer = std::sync::Mutex::new(stream);
        let client = Client::remote(move |request: &Request| {
            let frame = encode(request)?;
            let mut stream = writer.lock().unwrap_or_else(|p| p.into_inner());
            stream.write_all(&frame)
        });
        Ok((client, rx))
    }
}

#[cfg(windows)]
mod imp {
    use std::io::{self, ErrorKind, Read, Write};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{Receiver, TryRecvError, channel};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use interprocess::os::windows::named_pipe::{
        DuplexPipeStream, PipeListenerOptions, PipeMode, pipe_mode,
    };
    use interprocess::os::windows::security_descriptor::SecurityDescriptor;
    use widestring::U16CString;

    use super::*;

    /// Only the pipe's owner and the system may open it.
    const PIPE_ACL: &str = "D:P(A;;GA;;;OW)(A;;GA;;;SY)";
    /// How often an idle connection looks again. Pipes here are
    /// non-blocking, because a blocking read would hold up writes on the
    /// same pipe.
    const POLL: Duration = Duration::from_millis(10);

    type Pipe = DuplexPipeStream<pipe_mode::Bytes>;

    pub fn socket_path(name: &str) -> Option<PathBuf> {
        let user = std::env::var("USERNAME").unwrap_or_default();
        let user: String = user
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        Some(PathBuf::from(format!(r"\\.\pipe\hushjar-{user}-{name}")))
    }

    pub struct Listener {
        stop: Arc<AtomicBool>,
    }

    impl Drop for Listener {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
        }
    }

    /// Writes a whole frame to a non-blocking pipe.
    fn write_all(pipe: &mut Pipe, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            match pipe.write(data) {
                Ok(0) => return Err(ErrorKind::WriteZero.into()),
                Ok(n) => data = &data[n..],
                Err(e) if e.kind() == ErrorKind::WouldBlock => std::thread::sleep(POLL),
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Reads what is there. `Ok(false)` when nothing was.
    fn read_some(pipe: &mut Pipe, frames: &mut Frames) -> io::Result<bool> {
        let mut chunk = zeroize::Zeroizing::new([0u8; 16 * 1024]);
        match pipe.read(&mut *chunk) {
            Ok(0) => Err(ErrorKind::UnexpectedEof.into()),
            Ok(n) => {
                frames.feed(&chunk[..n]);
                Ok(true)
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }

    /// Reads one frame, polling, until `HANDSHAKE_WAIT` has passed.
    fn recv_polling(pipe: &mut Pipe, frames: &mut Frames) -> io::Result<serde_json::Value> {
        let deadline = std::time::Instant::now() + HANDSHAKE_WAIT;
        loop {
            if let Some(value) = frames.next()? {
                return Ok(value);
            }
            if !read_some(pipe, frames)? {
                if std::time::Instant::now() > deadline {
                    return Err(ErrorKind::TimedOut.into());
                }
                std::thread::sleep(POLL);
            }
        }
    }

    pub fn answers(path: &Path) -> bool {
        Pipe::connect_by_path(path).is_ok()
    }

    /// One connection on the daemon's side, in one thread: the handshake,
    /// then requests and messages.
    fn serve(mut pipe: Pipe, daemon: &Daemon, stop: &AtomicBool) {
        let mut frames = Frames::default();
        let same = {
            let pipe = std::cell::RefCell::new(&mut pipe);
            greet_client(
                daemon,
                &mut |frame| write_all(&mut pipe.borrow_mut(), frame),
                &mut || recv_polling(&mut pipe.borrow_mut(), &mut frames),
            )
        };
        if !matches!(same, Ok(true)) {
            return;
        }
        let pid = pipe.client_process_id().ok().filter(|&pid| pid != 0);
        let (client, messages) = daemon.connect_from(pid);
        while !stop.load(Ordering::SeqCst) {
            let mut idle = true;
            match read_some(&mut pipe, &mut frames) {
                Ok(read) => idle &= !read,
                Err(_) => return,
            }
            loop {
                match frames.next::<Request>() {
                    Ok(Some(request)) => client.send(request),
                    Ok(None) => break,
                    Err(_) => return,
                }
            }
            loop {
                match messages.try_recv() {
                    Ok(message) => {
                        idle = false;
                        let closing = matches!(message, Message::Closing);
                        if encode(&message)
                            .and_then(|frame| write_all(&mut pipe, &frame))
                            .is_err()
                            || closing
                        {
                            return;
                        }
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => return,
                }
            }
            if idle {
                std::thread::sleep(POLL);
            }
        }
    }

    pub fn listen(daemon: Daemon, path: &Path) -> io::Result<Listener> {
        let acl = U16CString::from_str(PIPE_ACL).map_err(io::Error::other)?;
        let descriptor = SecurityDescriptor::deserialize(&acl)?;
        let listener = PipeListenerOptions::new()
            .path(path)
            .mode(PipeMode::Bytes)
            .nonblocking(true)
            .security_descriptor(Some(descriptor))
            .create_duplex::<pipe_mode::Bytes>()
            .map_err(|error| match error.kind() {
                ErrorKind::PermissionDenied | ErrorKind::AlreadyExists => {
                    io::Error::new(ErrorKind::AddrInUse, "a Hushjar daemon is already running")
                }
                _ => error,
            })?;
        let stop = Arc::new(AtomicBool::new(false));
        let accept_stop = stop.clone();
        std::thread::Builder::new()
            .name("hushjar-daemon-accept".into())
            .spawn(move || {
                while !accept_stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok(pipe) => {
                            let daemon = daemon.clone();
                            let stop = accept_stop.clone();
                            let _ = std::thread::Builder::new()
                                .name("hushjar-daemon-conn".into())
                                .spawn(move || serve(pipe, &daemon, &stop));
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => std::thread::sleep(POLL),
                        Err(_) => std::thread::sleep(Duration::from_millis(200)),
                    }
                }
            })?;
        Ok(Listener { stop })
    }

    pub fn connect(
        path: &Path,
        replace: Replace,
    ) -> Result<(Client, Receiver<Message>), ConnectError> {
        let mut pipe = Pipe::connect_by_path(path)?;
        pipe.set_nonblocking(true)?;
        let mut frames = Frames::default();
        {
            let pipe = std::cell::RefCell::new(&mut pipe);
            greet_daemon(
                replace,
                &mut |frame| write_all(&mut pipe.borrow_mut(), frame),
                &mut || recv_polling(&mut pipe.borrow_mut(), &mut frames),
            )?;
        }
        let pipe = Arc::new(Mutex::new(pipe));
        let (tx, rx) = channel();
        let reader = pipe.clone();
        std::thread::Builder::new()
            .name("hushjar-daemon-client".into())
            .spawn(move || {
                let mut frames = frames;
                loop {
                    let read = {
                        let mut pipe = reader.lock().unwrap_or_else(|p| p.into_inner());
                        read_some(&mut pipe, &mut frames)
                    };
                    match read {
                        Ok(true) => {}
                        Ok(false) => std::thread::sleep(POLL),
                        Err(_) => return,
                    }
                    loop {
                        match frames.next::<Message>() {
                            Ok(Some(message)) => {
                                if tx.send(message).is_err() {
                                    return;
                                }
                            }
                            Ok(None) => break,
                            Err(_) => return,
                        }
                    }
                }
            })?;
        let client = Client::remote(move |request: &Request| {
            let frame = encode(request)?;
            let mut pipe = pipe.lock().unwrap_or_else(|p| p.into_inner());
            write_all(&mut pipe, &frame)
        });
        Ok((client, rx))
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    use super::*;

    pub struct Listener;

    pub fn socket_path(_name: &str) -> Option<PathBuf> {
        None
    }

    pub fn listen(_daemon: Daemon, _path: &Path) -> io::Result<Listener> {
        Err(ErrorKind::Unsupported.into())
    }

    pub fn answers(_path: &Path) -> bool {
        false
    }

    pub fn connect(
        _path: &Path,
        _replace: Replace,
    ) -> Result<(Client, Receiver<Message>), ConnectError> {
        Err(ConnectError::Io(ErrorKind::Unsupported.into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_split_and_join() {
        let one = encode(&Request::List).unwrap();
        let two = encode(&Request::Shutdown).unwrap();
        let mut frames = Frames::default();
        frames.feed(&one[..3]);
        assert!(frames.next::<Request>().unwrap().is_none());
        frames.feed(&one[3..]);
        frames.feed(&two);
        assert!(matches!(
            frames.next::<Request>().unwrap(),
            Some(Request::List)
        ));
        assert!(matches!(
            frames.next::<Request>().unwrap(),
            Some(Request::Shutdown)
        ));
        assert!(frames.next::<Request>().unwrap().is_none());
    }

    /// Runs the daemon's side of the handshake against a client that
    /// claims `version` and asks for `replace`; returns whether the
    /// connection goes on and the verdict sent.
    fn handshake(daemon: &Daemon, version: &str, replace: Replace) -> (bool, Verdict) {
        let mut sent = Frames::default();
        let greeting = serde_json::to_value(Greeting {
            hushjar: version.into(),
            replace,
        })
        .unwrap();
        let same = greet_client(
            daemon,
            &mut |frame| {
                sent.feed(frame);
                Ok(())
            },
            &mut || Ok(greeting.clone()),
        )
        .unwrap();
        let hello: Hello = sent.next().unwrap().unwrap();
        assert_eq!(hello.hushjar, hushjar_core::VERSION);
        (same, sent.next().unwrap().unwrap())
    }

    fn temp_daemon(name: &str) -> (Daemon, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("hushjar-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = std::sync::Arc::new(hushjar_core::store::Store::open(dir.clone()).unwrap());
        (Daemon::start_with(store, false), dir)
    }

    #[test]
    fn the_same_version_goes_on() {
        let (daemon, dir) = temp_daemon("same");
        let (same, verdict) = handshake(&daemon, hushjar_core::VERSION, Replace::Always);
        assert!(same && verdict.same && !verdict.stopping);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn another_version_stops_the_daemon_only_when_asked() {
        let (daemon, dir) = temp_daemon("other");
        let (same, verdict) = handshake(&daemon, "r0001", Replace::Never);
        assert!(!same && !verdict.same && !verdict.stopping);

        // huja leaves a daemon with an app alone...
        let (app, app_rx) = daemon.connect();
        app.send(Request::Subscribe);
        assert!(matches!(app_rx.recv().unwrap(), Message::Welcome { .. }));
        while !daemon.app_running() {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let (_, verdict) = handshake(&daemon, "r0001", Replace::Headless);
        assert!(!verdict.stopping);
        // ...but a new app replaces it.
        let (_, verdict) = handshake(&daemon, "r0001", Replace::Always);
        assert!(verdict.stopping);
        daemon.wait();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn hj_replaces_a_daemon_without_an_app() {
        let (daemon, dir) = temp_daemon("headless");
        let (_, verdict) = handshake(&daemon, "r0001", Replace::Headless);
        assert!(verdict.stopping);
        daemon.wait();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_client_learns_the_other_version() {
        let frames = [
            serde_json::to_value(Hello {
                hushjar: "r0001".into(),
            })
            .unwrap(),
            serde_json::to_value(Verdict {
                same: false,
                stopping: true,
            })
            .unwrap(),
        ];
        let mut next = frames.into_iter();
        let result = greet_daemon(Replace::Headless, &mut |_| Ok(()), &mut || {
            Ok(next.next().unwrap())
        });
        assert!(matches!(
            result,
            Err(ConnectError::OtherVersion { version, stopping: true }) if version == "r0001"
        ));
    }

    #[test]
    fn folders_get_their_own_socket() {
        let a = folder_tag(Path::new("/home/a/.local/share/hushjar"));
        let b = folder_tag(Path::new("/tmp/test"));
        assert_ne!(a, b);
        assert_eq!(a.len(), 16);
    }

    #[cfg(unix)]
    #[test]
    fn a_client_talks_to_the_daemon_over_the_socket() {
        let dir = std::env::temp_dir().join(format!("hushjar-transport-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store =
            std::sync::Arc::new(hushjar_core::store::Store::open(dir.join("data")).unwrap());
        let daemon = Daemon::start_with(store, false);
        let socket = dir.join("run").join("daemon.sock");
        let _listener = listen(&daemon, &socket).unwrap();
        // A second daemon on the same socket is refused.
        assert!(listen(&daemon, &socket).is_err());
        let (client, messages) = connect(&socket, Replace::Never).unwrap();
        assert!(matches!(messages.recv().unwrap(), Message::Welcome { .. }));
        client.send(Request::List);
        assert!(matches!(
            messages.recv().unwrap(),
            Message::Items { items, .. } if items.is_empty()
        ));
        client.send(Request::Shutdown);
        assert!(matches!(messages.recv().unwrap(), Message::Closing));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
