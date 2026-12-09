//! The Hushjar daemon: it owns the accounts, one worker thread each, and
//! serves clients. The desktop app and the `hj` command are both clients;
//! the app can also host the daemon in its own process.
//!
//! See `docs/daemon.md` for the design.

pub mod daemon;
pub mod exchange;
pub mod pacing;
pub mod transport;
pub mod worker;
