//! The Hushjar daemon: it owns the accounts, one worker thread each, and
//! serves clients. The desktop app and the `huja` command are both clients;
//! the app can also host the daemon in its own process.
//!
//! See `docs/daemon.md` for the design.

pub mod daemon;
pub mod exchange;
pub mod keyring;
pub mod pacing;
pub mod settings;
pub mod ssh;
pub mod transport;
pub mod worker;

/// The application ID: the Wayland app ID and X11 window class, matching
/// the desktop entry and icon names in `packaging/linux`. Keyring entries
/// are filed under it too.
pub const APP_ID: &str = "io.github.lkarlslund.Hushjar";
