//! Small secrets kept outside Hushjar's data folder, in the system's keyring:
//! the Secret Service on Linux (KWallet, GNOME Keyring), the Keychain on
//! macOS and the Credential Manager on Windows. The app supplies the
//! platform's keyring to [`Store::with_keyring`](crate::store::Store::with_keyring);
//! this crate only uses it through the [`Keyring`] trait.
//!
//! The keyring is opened by the user's login, so a copy of the data folder
//! alone (a backup, a synced folder, a removed disk) is not enough to use
//! what the secrets protect.

use std::collections::HashMap;
use std::io;
use std::sync::Mutex;

use zeroize::Zeroizing;

/// A place for small secrets that lives outside the data folder.
pub trait Keyring: Send + Sync {
    /// Stores `secret` under `name`, replacing any earlier one.
    fn store(&self, name: &str, secret: &[u8]) -> io::Result<()>;
    /// The secret stored under `name`, or `None` when there is none.
    fn load(&self, name: &str) -> io::Result<Option<Zeroizing<Vec<u8>>>>;
    /// Removes the secret stored under `name`. Missing is not an error.
    fn delete(&self, name: &str) -> io::Result<()>;
}

/// A keyring held in memory, for tests.
#[derive(Default)]
pub struct MemoryKeyring(Mutex<HashMap<String, Zeroizing<Vec<u8>>>>);

impl Keyring for MemoryKeyring {
    fn store(&self, name: &str, secret: &[u8]) -> io::Result<()> {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        map.insert(name.into(), Zeroizing::new(secret.to_vec()));
        Ok(())
    }

    fn load(&self, name: &str) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        let map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        Ok(map.get(name).cloned())
    }

    fn delete(&self, name: &str) -> io::Result<()> {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(name);
        Ok(())
    }
}
