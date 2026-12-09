//! The app's handles on the account workers, which run in the daemon (in
//! this process or another; see `hushjar_daemon`).

use hushjar_daemon::daemon::{Client, Request};
pub use hushjar_daemon::worker::{Command, Event, Second, SignInRequest};

/// Where one account's commands go.
#[derive(Clone)]
pub struct Tx {
    client: Client,
    account: String,
}

impl Tx {
    /// Sends a command to the account's worker. The daemon answers with
    /// events; a command for an account that is gone fails with one.
    pub fn send(&self, command: Command) -> Result<(), std::convert::Infallible> {
        self.client.command(&self.account, command);
        Ok(())
    }
}

/// A handle on one account's worker in the daemon.
pub struct Worker {
    pub tx: Tx,
}

impl Worker {
    pub fn account(client: &Client, id: &str) -> Self {
        Self {
            tx: Tx {
                client: client.clone(),
                account: id.to_string(),
            },
        }
    }

    /// A fresh worker for adding an account; its events arrive under the
    /// empty account ID until it has signed in.
    pub fn sign_in(client: &Client) -> Self {
        client.send(Request::NewSignIn);
        Self::account(client, "")
    }
}
