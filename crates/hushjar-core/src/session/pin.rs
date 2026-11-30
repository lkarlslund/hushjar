//! Unlocking with a PIN.
//!
//! The user key is wrapped with a key derived from the PIN. A PIN is short,
//! so the derivation is made expensive: Argon2id with [`PIN_KDF`] and a
//! random salt, whatever the account itself uses. The attempt limit only
//! guards the unlock screen.
//!
//! A PIN kept after a restart (`persist`) also needs a random secret held in
//! the system keyring ([`crate::keyring`]), mixed into the key. Someone with
//! only a copy of the data folder then has nothing to guess the PIN
//! against. Without a keyring the PIN cannot be kept. Without `persist` the
//! data lives only in the app's memory and the master password is needed
//! after a restart, which is Bitwarden's default.
//!
//! Earlier versions stored Bitwarden's form ("pinKeyEncryptedUserKey": the
//! account's key derivation over the PIN with the email as salt, and no
//! keyring secret). Such data still unlocks once and is then replaced.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::{Session, SessionError};
use crate::crypto::{self, CryptoError, Kdf, SymmetricKey};
use crate::store::{Profile, Store};

/// Wrong PINs allowed before PIN unlock is turned off.
pub const MAX_PIN_ATTEMPTS: u32 = 5;

/// The key derivation for new PINs: Argon2id with far more memory than an
/// account usually has, so each guess costs a copy of the data a lot.
pub const PIN_KDF: Kdf = Kdf::Argon2id {
    iterations: 3,
    memory_mib: 256,
    parallelism: 4,
};

/// The format of PIN data written now. Data without a version is
/// Bitwarden's form.
const FORMAT: u32 = 2;

/// What PIN unlock needs: the user key wrapped with the PIN key, and how
/// many wrong PINs have been entered since the last success.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct PinUnlock {
    #[serde(default)]
    format: u32,
    /// The user key encrypted with the stretched PIN key.
    encrypted_user_key: String,
    /// The settings the PIN key was derived with.
    kdf: Kdf,
    /// The random salt, base64. Empty in Bitwarden's form, which salts
    /// with the email.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    salt: String,
    failed_attempts: u32,
}

impl fmt::Debug for PinUnlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PinUnlock(failed_attempts: {})", self.failed_attempts)
    }
}

impl PinUnlock {
    /// Wraps the user key with a key derived from the PIN, a new random
    /// salt and, for a stored PIN, the keyring secret.
    pub fn new(
        user: &SymmetricKey,
        pin: &str,
        secret: Option<&[u8]>,
        kdf: Kdf,
    ) -> Result<Self, CryptoError> {
        let mut unlock = Self {
            format: FORMAT,
            encrypted_user_key: String::new(),
            kdf,
            salt: B64.encode(crypto::random_bytes::<16>()),
            failed_attempts: 0,
        };
        unlock.encrypted_user_key = unlock.key(pin, "", secret)?.wrap_key(user);
        Ok(unlock)
    }

    /// Whether this is Bitwarden's form, which earlier versions stored.
    fn is_legacy(&self) -> bool {
        self.format < FORMAT
    }

    /// The key that wraps the user key. `email` only matters for
    /// Bitwarden's form, `secret` only for the current one.
    fn key(
        &self,
        pin: &str,
        email: &str,
        secret: Option<&[u8]>,
    ) -> Result<SymmetricKey, CryptoError> {
        if self.is_legacy() {
            return Ok(crypto::stretch(&*crypto::master_key(pin, email, self.kdf)?));
        }
        let salt = Zeroizing::new(B64.decode(&self.salt).map_err(|_| CryptoError::Malformed)?);
        let derived = crypto::derive_kdf(pin, &salt, self.kdf)?;
        let Some(secret) = secret else {
            return Ok(crypto::stretch(&derived));
        };
        // HKDF-Extract with the keyring secret as salt.
        let mut mac =
            <Hmac<Sha256> as KeyInit>::new_from_slice(secret).map_err(|_| CryptoError::KeySize)?;
        mac.update(&derived[..]);
        let prk = Zeroizing::new(<[u8; 32]>::from(mac.finalize().into_bytes()));
        Ok(crypto::stretch(&prk))
    }

    /// Wrong PINs that may still be entered.
    pub fn attempts_left(&self) -> u32 {
        MAX_PIN_ATTEMPTS.saturating_sub(self.failed_attempts)
    }

    /// Checks a PIN and returns the user key. Counts a wrong PIN; once the
    /// limit is reached every later attempt fails with `PinUnavailable`.
    fn attempt(
        &mut self,
        pin: &str,
        email: &str,
        secret: Option<&[u8]>,
    ) -> Result<SymmetricKey, SessionError> {
        if self.attempts_left() == 0 {
            return Err(SessionError::PinUnavailable);
        }
        match self
            .key(pin, email, secret)?
            .unwrap_key(&self.encrypted_user_key)
        {
            Ok(user) => {
                self.failed_attempts = 0;
                Ok(user)
            }
            Err(CryptoError::Authentication) => {
                self.failed_attempts += 1;
                match self.attempts_left() {
                    0 => Err(SessionError::PinUnavailable),
                    left => Err(SessionError::WrongPin {
                        attempts_left: left,
                    }),
                }
            }
            Err(other) => Err(other.into()),
        }
    }

    fn to_json(&self) -> Result<Zeroizing<Vec<u8>>, SessionError> {
        Ok(Zeroizing::new(
            serde_json::to_vec(self).map_err(std::io::Error::other)?,
        ))
    }
}

impl Session {
    /// Sets up PIN unlock. With `persist`, the data is stored with the
    /// account and a new secret in the keyring, so the PIN works after a
    /// restart; without a keyring that fails with
    /// [`SessionError::NoKeyring`]. Otherwise any stored PIN is removed and
    /// only the returned value, held in memory, can unlock.
    pub fn enable_pin(
        &self,
        store: &Store,
        pin: &str,
        persist: bool,
    ) -> Result<PinUnlock, SessionError> {
        if pin.is_empty() {
            return Err(SessionError::PinUnavailable);
        }
        if !persist {
            store.remove_pin(&self.profile.id)?;
            return Ok(PinUnlock::new(&self.keys.user, pin, None, PIN_KDF)?);
        }
        store_pin(store, &self.profile.id, &self.keys.user, pin, PIN_KDF)
    }

    /// Turns stored PIN unlock off. The app also drops any value it holds.
    pub fn disable_pin(store: &Store, profile: &Profile) -> Result<(), SessionError> {
        Ok(store.remove_pin(&profile.id)?)
    }

    /// Whether the account has a stored PIN that can still be used. Only
    /// looks at the data folder, so it never opens the keyring.
    pub fn has_stored_pin(store: &Store, profile: &Profile) -> bool {
        Self::stored_pin(store, profile).is_some_and(|p| p.attempts_left() > 0)
    }

    fn stored_pin(store: &Store, profile: &Profile) -> Option<PinUnlock> {
        let data = Zeroizing::new(store.read_pin(&profile.id).ok()?);
        serde_json::from_slice(&data).ok()
    }

    /// Unlocks with a PIN, from `held` when the app keeps PIN unlock in
    /// memory or else from the stored data. Ends in the same state as
    /// [`Session::unlock`].
    ///
    /// A wrong PIN gives [`SessionError::WrongPin`]. After
    /// [`MAX_PIN_ATTEMPTS`] wrong PINs, or when there is no keyring or it no longer has
    /// the PIN's secret, the stored data is deleted and the result is
    /// [`SessionError::PinUnavailable`]; the app should then drop its held
    /// value and ask for the master password. A keyring that cannot be
    /// reached gives [`SessionError::Keyring`] and changes nothing.
    pub fn unlock_with_pin(
        store: &Store,
        profile: &Profile,
        pin: &str,
        held: Option<&mut PinUnlock>,
    ) -> Result<Session, SessionError> {
        let user = match held {
            Some(unlock) => unlock.attempt(pin, &profile.email, None)?,
            None => Self::attempt_stored_pin(store, profile, pin)?,
        };
        Self::open_offline(store, profile, user)
    }

    /// Checks a PIN against the stored data. The failed attempt is written
    /// before the check, so stopping the app mid-check still counts it.
    fn attempt_stored_pin(
        store: &Store,
        profile: &Profile,
        pin: &str,
    ) -> Result<SymmetricKey, SessionError> {
        let id = &profile.id;
        let mut unlock = Self::stored_pin(store, profile).ok_or(SessionError::PinUnavailable)?;
        if unlock.attempts_left() == 0 {
            store.remove_pin(id)?;
            return Err(SessionError::PinUnavailable);
        }
        let secret = if unlock.is_legacy() {
            None
        } else {
            // Without its secret (or any keyring to hold it) the PIN can
            // never work again.
            let found = match store.keyring() {
                Some(keyring) => keyring.load(&Store::pin_secret_name(id)),
                None => Ok(None),
            };
            match found {
                Ok(Some(secret)) => Some(secret),
                Ok(None) => {
                    store.remove_pin(id)?;
                    return Err(SessionError::PinUnavailable);
                }
                Err(e) => return Err(SessionError::Keyring(e)),
            }
        };
        let mut counted = unlock.clone();
        counted.failed_attempts += 1;
        store.write_pin(id, &counted.to_json()?)?;
        let result = unlock.attempt(pin, &profile.email, secret.as_ref().map(|s| &s[..]));
        match &result {
            // Bitwarden's form is replaced, or removed without a keyring;
            // the unlock goes ahead either way.
            Ok(user) if unlock.is_legacy() => {
                if store_pin(store, id, user, pin, PIN_KDF).is_err() {
                    store.remove_pin(id)?;
                }
            }
            Ok(_) => store.write_pin(id, &unlock.to_json()?)?,
            Err(SessionError::PinUnavailable) => store.remove_pin(id)?,
            Err(_) => {}
        }
        result
    }
}

/// Stores PIN unlock for an account under a new keyring secret.
fn store_pin(
    store: &Store,
    id: &str,
    user: &SymmetricKey,
    pin: &str,
    kdf: Kdf,
) -> Result<PinUnlock, SessionError> {
    let keyring = store.keyring().ok_or(SessionError::NoKeyring)?;
    let secret = Zeroizing::new(crypto::random_bytes::<32>());
    let unlock = PinUnlock::new(user, pin, Some(&secret[..]), kdf)?;
    keyring
        .store(&Store::pin_secret_name(id), &secret[..])
        .map_err(SessionError::Keyring)?;
    store.write_pin(id, &unlock.to_json()?)?;
    Ok(unlock)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::api::{Device, Server};
    use crate::keyring::{Keyring, MemoryKeyring};

    fn kdf() -> Kdf {
        Kdf::Pbkdf2 { iterations: 5_000 }
    }

    const EMAIL: &str = "pin@example.invalid";

    fn profile() -> Profile {
        Profile {
            id: "pin-1".into(),
            email: EMAIL.into(),
            server: Server::parse("bitwarden.eu").unwrap(),
            kdf: kdf(),
            user_id: "u".into(),
            encrypted_user_key: "2.x|y|z".into(),
            encrypted_private_key: None,
            device: Device::new(),
            tint: [1, 2, 3],
        }
    }

    fn temp_store() -> (Store, std::path::PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("hushjar-pin-{}", uuid::Uuid::new_v4().simple()));
        (Store::open(dir.clone()).unwrap(), dir)
    }

    /// What earlier versions stored: Bitwarden's PinKey, the account's key
    /// derivation over PIN and email, stretched, with no keyring secret.
    fn legacy(user: &SymmetricKey, pin: &str) -> PinUnlock {
        let key = crypto::stretch(&crypto::master_key(pin, EMAIL, kdf()).unwrap());
        PinUnlock {
            format: 0,
            encrypted_user_key: key.wrap_key(user),
            kdf: kdf(),
            salt: String::new(),
            failed_attempts: 0,
        }
    }

    fn stored(store: &Store) -> serde_json::Value {
        serde_json::from_slice(&store.read_pin("pin-1").unwrap()).unwrap()
    }

    #[test]
    fn opens_with_the_right_pin_only() {
        let user = SymmetricKey::generate();
        let mut unlock = PinUnlock::new(&user, "4321", None, kdf()).unwrap();
        let opened = unlock.attempt("4321", EMAIL, None).unwrap();
        assert_eq!(opened.to_bytes(), user.to_bytes());
        assert!(matches!(
            unlock.attempt("1234", EMAIL, None),
            Err(SessionError::WrongPin { attempts_left: 4 })
        ));
        // A success resets the count.
        unlock.attempt("4321", EMAIL, None).unwrap();
        assert_eq!(unlock.attempts_left(), MAX_PIN_ATTEMPTS);
    }

    #[test]
    fn the_right_pin_needs_the_keyring_secret() {
        let user = SymmetricKey::generate();
        let secret = [7u8; 32];
        let mut unlock = PinUnlock::new(&user, "4321", Some(&secret), kdf()).unwrap();
        assert!(matches!(
            unlock.attempt("4321", EMAIL, None),
            Err(SessionError::WrongPin { .. })
        ));
        assert!(matches!(
            unlock.attempt("4321", EMAIL, Some(&[8u8; 32])),
            Err(SessionError::WrongPin { .. })
        ));
        let opened = unlock.attempt("4321", EMAIL, Some(&secret)).unwrap();
        assert_eq!(opened.to_bytes(), user.to_bytes());
    }

    #[test]
    fn each_pin_gets_its_own_salt() {
        let user = SymmetricKey::generate();
        let a = PinUnlock::new(&user, "4321", None, kdf()).unwrap();
        let b = PinUnlock::new(&user, "4321", None, kdf()).unwrap();
        assert_ne!(a.salt, b.salt);
        // The email plays no part any more.
        let mut a = a;
        assert!(a.attempt("4321", "other@example.invalid", None).is_ok());
    }

    #[test]
    fn letters_and_long_pins_work() {
        let user = SymmetricKey::generate();
        let pin = "Blå hest 42!";
        let mut unlock = PinUnlock::new(&user, pin, None, kdf()).unwrap();
        assert!(unlock.attempt(pin, EMAIL, None).is_ok());
        assert!(unlock.attempt("blå hest 42!", EMAIL, None).is_err());
    }

    #[test]
    fn locks_after_too_many_wrong_pins() {
        let user = SymmetricKey::generate();
        let mut unlock = PinUnlock::new(&user, "2468", None, kdf()).unwrap();
        for left in (1..MAX_PIN_ATTEMPTS).rev() {
            assert!(matches!(
                unlock.attempt("0000", EMAIL, None),
                Err(SessionError::WrongPin { attempts_left }) if attempts_left == left
            ));
        }
        assert!(matches!(
            unlock.attempt("0000", EMAIL, None),
            Err(SessionError::PinUnavailable)
        ));
        // Even the right PIN no longer works.
        assert!(matches!(
            unlock.attempt("2468", EMAIL, None),
            Err(SessionError::PinUnavailable)
        ));
    }

    #[test]
    fn debug_hides_the_wrapped_key() {
        let unlock = PinUnlock::new(&SymmetricKey::generate(), "1", None, kdf()).unwrap();
        assert_eq!(format!("{unlock:?}"), "PinUnlock(failed_attempts: 0)");
    }

    #[test]
    fn a_stored_pin_needs_a_keyring() {
        let (store, dir) = temp_store();
        let user = SymmetricKey::generate();
        assert!(matches!(
            store_pin(&store, "pin-1", &user, "1357", kdf()),
            Err(SessionError::NoKeyring)
        ));
        assert!(store.read_pin("pin-1").is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_stored_pin_keeps_its_secret_in_the_keyring() {
        let keyring = Arc::new(MemoryKeyring::default());
        let (store, dir) = temp_store();
        let store = store.with_keyring(keyring.clone());
        let user = SymmetricKey::generate();
        store_pin(&store, "pin-1", &user, "1357", kdf()).unwrap();
        let secret = keyring.load("pin/pin-1").unwrap().unwrap();
        assert_eq!(secret.len(), 32);
        let data = store.read_pin("pin-1").unwrap();
        assert!(!data.windows(32).any(|w| w == &secret[..]));
        assert_eq!(stored(&store)["format"], 2);

        let opened = Session::attempt_stored_pin(&store, &profile(), "1357").unwrap();
        assert_eq!(opened.to_bytes(), user.to_bytes());

        // Wrong PINs are counted on disk.
        assert!(matches!(
            Session::attempt_stored_pin(&store, &profile(), "0000"),
            Err(SessionError::WrongPin { attempts_left: 4 })
        ));
        assert_eq!(stored(&store)["failed_attempts"], 1);

        // Turning the PIN off removes the secret too.
        Session::disable_pin(&store, &profile()).unwrap();
        assert!(keyring.load("pin/pin-1").unwrap().is_none());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_copy_of_the_data_folder_alone_cannot_use_the_pin() {
        let (store, dir) = temp_store();
        let store = store.with_keyring(Arc::new(MemoryKeyring::default()));
        let user = SymmetricKey::generate();
        store_pin(&store, "pin-1", &user, "1357", kdf()).unwrap();

        // The same files, with another (empty) keyring.
        let copy = Store::open(dir.clone())
            .unwrap()
            .with_keyring(Arc::new(MemoryKeyring::default()));
        assert!(Session::has_stored_pin(&copy, &profile()));
        assert!(matches!(
            Session::attempt_stored_pin(&copy, &profile(), "1357"),
            Err(SessionError::PinUnavailable)
        ));
        // The data is useless there, so it is removed.
        assert!(!Session::has_stored_pin(&copy, &profile()));

        // The same with no keyring at all.
        let (store, dir2) = temp_store();
        let store = store.with_keyring(Arc::new(MemoryKeyring::default()));
        store_pin(&store, "pin-1", &user, "1357", kdf()).unwrap();
        let bare = Store::open(dir2.clone()).unwrap();
        assert!(matches!(
            Session::attempt_stored_pin(&bare, &profile(), "1357"),
            Err(SessionError::PinUnavailable)
        ));
        assert!(!Session::has_stored_pin(&bare, &profile()));
        std::fs::remove_dir_all(dir).unwrap();
        std::fs::remove_dir_all(dir2).unwrap();
    }

    #[test]
    fn bitwardens_form_unlocks_once_and_is_replaced() {
        let keyring = Arc::new(MemoryKeyring::default());
        let (store, dir) = temp_store();
        let store = store.with_keyring(keyring.clone());
        let user = SymmetricKey::generate();
        store
            .write_pin("pin-1", &legacy(&user, "1357").to_json().unwrap())
            .unwrap();
        assert!(stored(&store).get("format").is_none() || stored(&store)["format"] == 0);
        let opened = Session::attempt_stored_pin(&store, &profile(), "1357").unwrap();
        assert_eq!(opened.to_bytes(), user.to_bytes());
        let now = stored(&store);
        assert_eq!(now["format"], 2);
        assert_eq!(now["kdf"]["memory_mib"], 256);
        assert!(keyring.load("pin/pin-1").unwrap().is_some());
        let again = Session::attempt_stored_pin(&store, &profile(), "1357").unwrap();
        assert_eq!(again.to_bytes(), user.to_bytes());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn bitwardens_form_is_removed_without_a_keyring() {
        let (store, dir) = temp_store();
        let user = SymmetricKey::generate();
        store
            .write_pin("pin-1", &legacy(&user, "1357").to_json().unwrap())
            .unwrap();
        let opened = Session::attempt_stored_pin(&store, &profile(), "1357").unwrap();
        assert_eq!(opened.to_bytes(), user.to_bytes());
        assert!(store.read_pin("pin-1").is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
