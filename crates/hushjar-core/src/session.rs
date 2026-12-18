//! An unlocked account: signing in, offline unlock, sync and saving.
//!
//! A session is used from one worker thread at a time; the app sends it
//! commands and receives copies of the decrypted vault.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::api::{
    ApiError, Client, Device, FileUpload, Login, MAX_FILE_BYTES, PasswordGrant, SecondFactor,
    Server, TwoFactorChallenge, TwoFactorProvider, field, field_str,
};
use crate::crypto::{self, CryptoError, HashPurpose, Kdf, PrivateKey, SymmetricKey};
use crate::exchange::import::{self, ImportSummary, ParsedImport};
use crate::policy::Policies;
use crate::send::{self, SendEntry, SendFile, SendKind};
use crate::store::{Profile, Store};
use crate::vault::{self, Item, Keys, Vault, VaultError};

mod device_login;
mod offline;
use offline::{Action, Change, merged};
mod pin;

pub use device_login::{DeviceLogin, DeviceLoginStatus, request_public_key};
pub use pin::{MAX_PIN_ATTEMPTS, PIN_KDF, PinUnlock};

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("wrong master password")]
    WrongPassword,
    #[error("two-step login is required")]
    TwoFactorRequired(TwoFactorChallenge),
    /// Sign in again with the emailed code in [`SignInOptions`], using the
    /// same device.
    #[error("enter the code sent to your email to confirm this new device")]
    NewDeviceVerificationRequired,
    #[error("wrong PIN; {attempts_left} attempts left")]
    WrongPin { attempts_left: u32 },
    #[error("PIN unlock is not available; unlock with the master password")]
    PinUnavailable,
    #[error("a PIN can only be kept after a restart with a system keyring, and none was found")]
    NoKeyring,
    #[error("the system keyring could not be used: {0}")]
    Keyring(std::io::Error),
    #[error("the saved key no longer opens this account; unlock with the master password")]
    KeyRejected,
    #[error("the login request has not been approved")]
    NotApproved,
    #[error("sign in again to reconnect this account")]
    SignInRequired,
    #[error("{0}")]
    Api(ApiError),
    #[error("{0}")]
    Vault(#[from] VaultError),
    #[error("encryption failed: {0}")]
    Crypto(#[from] CryptoError),
    #[error("could not save to disk: {0}")]
    Storage(#[from] std::io::Error),
    #[error("there is no offline copy of this account yet; connect to sign in")]
    NoOfflineCopy,
    #[error("the server could not confirm whether the item was saved; check after syncing")]
    SaveUncertain,
    #[error("this item is read-only for your account")]
    ReadOnly,
    #[error("it is no longer in this vault; sync and try again")]
    NotFound,
    #[error("the file is larger than the 500 MiB Bitwarden allows")]
    FileTooLarge,
    #[error("this server does not support archiving")]
    ArchiveUnsupported,
    #[error("{0}")]
    Invalid(String),
}

impl From<ApiError> for SessionError {
    fn from(error: ApiError) -> Self {
        match error {
            ApiError::TwoFactorRequired(p) => SessionError::TwoFactorRequired(p),
            ApiError::NewDeviceVerificationRequired => SessionError::NewDeviceVerificationRequired,
            ApiError::Unauthorized => SessionError::SignInRequired,
            other => SessionError::Api(other),
        }
    }
}

/// Avatar colours handed out to accounts in turn.
const TINTS: [[u8; 3]; 6] = [
    [0x2f, 0x6f, 0xdb],
    [0x1d, 0x8f, 0x58],
    [0xb0, 0x47, 0x9b],
    [0xc9, 0x6a, 0x12],
    [0x13, 0x86, 0x93],
    [0x8a, 0x5c, 0xd6],
];

/// Extra proof and settings for a password sign-in.
#[derive(Default)]
pub struct SignInOptions<'a> {
    pub second: Option<SecondFactor<'a>>,
    /// The code Bitwarden emailed after [`SessionError::NewDeviceVerificationRequired`].
    pub new_device_code: Option<&'a str>,
    /// The device to sign in as when adding a new account. Keep the same one
    /// across retries: new-device codes and remembered two-step logins are
    /// tied to it. Ignored when reconnecting a saved account, which keeps its
    /// own device.
    pub device: Option<&'a Device>,
}

/// Who is signing in: what a new profile records besides the server.
struct Signer {
    email: String,
    kdf: Kdf,
    device: Device,
}

struct Online {
    access: Zeroizing<String>,
    expires: Instant,
}

pub struct Session {
    store: Store,
    pub profile: Profile,
    client: Client,
    keys: Keys,
    pub vault: Vault,
    sync: Value,
    pending: Vec<Change>,
    /// Local IDs of records created here and the server IDs that replaced
    /// them on upload, oldest first; copied into [`Vault::aliases`].
    aliases: Vec<(String, String)>,
    conflict: Option<(String, Value)>,
    online: Option<Online>,
    refresh: Option<Zeroizing<String>>,
    remember: Option<Zeroizing<String>>,
    pub synced_at: Option<u64>,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn cache_key(user: &crypto::SymmetricKey, profile: &Profile) -> Zeroizing<[u8; 32]> {
    user.derive_local(
        b"hushjar-cache",
        &format!("hushjar/cache/v1/{}", profile.id),
    )
}

fn cache_aad(profile: &Profile) -> Vec<u8> {
    format!("hushjar-cache-v1|{}|{}", profile.id, profile.user_id).into_bytes()
}

/// The folders to rename, as (id, new name), when `old_prefix` becomes
/// `new_prefix`: the folder with that exact name and those below it.
fn folder_renames(
    folders: &[vault::Folder],
    old_prefix: &str,
    new_prefix: &str,
) -> Vec<(String, String)> {
    let below = format!("{old_prefix}/");
    folders
        .iter()
        .filter_map(|f| {
            if f.name == old_prefix {
                Some((f.id.clone(), new_prefix.to_string()))
            } else {
                f.name
                    .strip_prefix(&below)
                    .map(|rest| (f.id.clone(), format!("{new_prefix}/{rest}")))
            }
        })
        .collect()
}

/// A missing archive endpoint means the server cannot archive.
fn archive_error(error: SessionError) -> SessionError {
    match error {
        SessionError::Api(ApiError::NotFound) => SessionError::ArchiveUnsupported,
        other => other,
    }
}

impl Session {
    /// Asks the server to email a two-step login code for this sign-in.
    pub fn send_email_code(
        server: &Server,
        email: &str,
        password: &str,
        device: &Device,
    ) -> Result<(), SessionError> {
        let client = Client::new(server.clone());
        let kdf = client.prelogin(email)?;
        let master = crypto::master_key(password, email, kdf)?;
        let hash = crypto::password_hash(&master, password, HashPurpose::Server);
        client.send_email_code(email, &hash, device)?;
        Ok(())
    }

    /// Asks Bitwarden to email another code for confirming a new device.
    /// Use the same device as the sign-in that asked for it.
    pub fn resend_new_device_code(
        server: &Server,
        email: &str,
        password: &str,
        device: &Device,
    ) -> Result<(), SessionError> {
        let email = crypto::normalize_email(email);
        let client = Client::new(server.clone());
        let kdf = client.prelogin(&email)?;
        let master = crypto::master_key(password, &email, kdf)?;
        let hash = crypto::password_hash(&master, password, HashPurpose::Server);
        client.resend_new_device_code(&email, &hash, device)?;
        Ok(())
    }

    /// Signs in online. With `existing`, reconnects that saved account and
    /// keeps its local identity; otherwise creates a new profile.
    pub fn sign_in(
        store: &Store,
        server: Server,
        email: &str,
        password: &str,
        second: Option<SecondFactor<'_>>,
        existing: Option<&Profile>,
    ) -> Result<Session, SessionError> {
        let options = SignInOptions {
            second,
            ..SignInOptions::default()
        };
        Self::sign_in_with(store, server, email, password, options, existing)
    }

    /// Signs in online with a new-device code or a chosen device, as
    /// [`Session::sign_in`] otherwise.
    pub fn sign_in_with(
        store: &Store,
        server: Server,
        email: &str,
        password: &str,
        options: SignInOptions<'_>,
        existing: Option<&Profile>,
    ) -> Result<Session, SessionError> {
        let email = crypto::normalize_email(email);
        let client = Client::new(server);
        let kdf = client.prelogin(&email)?;
        let master = crypto::master_key(password, &email, kdf)?;
        let hash = crypto::password_hash(&master, password, HashPurpose::Server);
        let device = existing
            .map(|p| p.device.clone())
            .or_else(|| options.device.cloned())
            .unwrap_or_default();
        let login = client.password_grant(&PasswordGrant {
            email: &email,
            secret: &hash,
            device: &device,
            second: options.second,
            new_device_code: options.new_device_code,
            auth_request: None,
        })?;
        let user = crypto::stretch(&master)
            .unwrap_key(&login.key)
            .map_err(|_| SessionError::WrongPassword)?;
        let who = Signer { email, kdf, device };
        Self::start_online(store, client, who, login, user, existing)
    }

    /// Finishes an online sign-in once the user key is known: syncs, then
    /// saves the profile and the offline copy. Shared by every way of
    /// signing in.
    fn start_online(
        store: &Store,
        client: Client,
        who: Signer,
        login: Login,
        user: SymmetricKey,
        existing: Option<&Profile>,
    ) -> Result<Session, SessionError> {
        let Signer { email, kdf, device } = who;
        let server = client.server.clone();
        let private = login
            .private_key
            .as_deref()
            .map(|k| PrivateKey::unwrap(&user, k))
            .transpose()?;

        let issued = Instant::now();
        let sync = client.sync(&login.access_token)?;
        let user_id = field(&sync, "profile")
            .and_then(|p| field_str(p, "id"))
            .unwrap_or_default()
            .to_string();
        if let Some(previous) = existing
            && previous.user_id != user_id
        {
            return Err(SessionError::Api(ApiError::Rejected(
                "this sign-in belongs to a different account".into(),
            )));
        }
        let profile = Profile {
            id: existing
                .map(|p| p.id.clone())
                .unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
            email,
            server,
            kdf,
            user_id,
            encrypted_user_key: login.key.clone(),
            encrypted_private_key: login.private_key.clone(),
            device,
            tint: existing
                .map(|p| p.tint)
                .unwrap_or(TINTS[store.profiles().len() % TINTS.len()]),
        };
        let keys = Keys::new(user, private.as_ref(), &sync);
        let vault = vault::decrypt_sync(&sync, &keys);
        let pending = if let Some(previous) = existing {
            match Self::open_offline(store, previous, keys.user.clone()) {
                Ok(local) => local.pending,
                Err(SessionError::NoOfflineCopy) => match store.logout_queue(&previous.id) {
                    Ok(sealed) => {
                        let plain = crypto::open(
                            &cache_key(&keys.user, previous),
                            b"hushjar-logout-queue-v1",
                            &sealed,
                        )?;
                        serde_json::from_slice(&plain).map_err(|_| CryptoError::Malformed)?
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
                    Err(e) => return Err(e.into()),
                },
                Err(e) => return Err(e),
            }
        } else {
            Vec::new()
        };
        let mut session = Session {
            store: store.clone(),
            profile,
            client,
            keys,
            vault,
            pending,
            aliases: Vec::new(),
            conflict: None,
            sync,
            online: Some(Online {
                access: login.access_token,
                expires: issued + Duration::from_secs(login.expires_in),
            }),
            refresh: Some(login.refresh_token),
            remember: login.two_factor_token,
            synced_at: Some(unix_now()),
        };
        session.refresh_local();
        store.save_profile(&session.profile)?;
        session.persist(store)?;
        store.clear_logout_queue(&session.profile.id)?;
        Ok(session)
    }

    /// Unlocks a saved account from its offline copy. The master password is
    /// checked by opening the stored user key; nothing is sent anywhere.
    pub fn unlock(
        store: &Store,
        profile: &Profile,
        password: &str,
    ) -> Result<Session, SessionError> {
        let master = crypto::master_key(password, &profile.email, profile.kdf)?;
        let user = crypto::stretch(&master)
            .unwrap_key(&profile.encrypted_user_key)
            .map_err(|_| SessionError::WrongPassword)?;
        Self::open_offline(store, profile, user)
    }

    /// Unlocks with a user key kept by the operating system, such as behind
    /// a biometric prompt (see [`Session::export_user_key`]). The key is
    /// checked first: it must open the account's private key, when there is
    /// one, and the authenticated offline copy.
    pub fn unlock_with_user_key(
        store: &Store,
        profile: &Profile,
        key: &[u8],
    ) -> Result<Session, SessionError> {
        let user = SymmetricKey::from_bytes(key).map_err(|_| SessionError::KeyRejected)?;
        if let Some(wrapped) = &profile.encrypted_private_key {
            PrivateKey::unwrap(&user, wrapped).map_err(|_| SessionError::KeyRejected)?;
        }
        match Self::open_offline(store, profile, user) {
            Err(SessionError::Crypto(CryptoError::Authentication)) => {
                Err(SessionError::KeyRejected)
            }
            other => other,
        }
    }

    /// The decrypted user key, for the app to keep behind an operating
    /// system prompt for biometric unlock. Never write it to disk unwrapped.
    pub fn export_user_key(&self) -> Zeroizing<Vec<u8>> {
        self.keys.user.to_bytes()
    }

    /// The account's ID on the server: the material for the account
    /// fingerprint phrase, together with [`Session::account_public_key`].
    pub fn user_id(&self) -> &str {
        &self.profile.user_id
    }

    /// The account's RSA public key as SubjectPublicKeyInfo DER, if the
    /// account has a key pair.
    pub fn account_public_key(&self) -> Option<Vec<u8>> {
        let wrapped = self.profile.encrypted_private_key.as_deref()?;
        let private = PrivateKey::unwrap(&self.keys.user, wrapped).ok()?;
        Some(private.public_key().to_der())
    }

    /// Opens the offline copy with the user key. Every way of unlocking ends
    /// here, so they all leave the session in the same state.
    fn open_offline(
        store: &Store,
        profile: &Profile,
        user: SymmetricKey,
    ) -> Result<Session, SessionError> {
        let sealed = store.read_cache(&profile.id).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                SessionError::NoOfflineCopy
            } else {
                SessionError::Storage(e)
            }
        })?;
        let plain = crypto::open(&cache_key(&user, profile), &cache_aad(profile), &sealed)?;
        let cache: Value = serde_json::from_slice(&plain).map_err(|_| CryptoError::Malformed)?;
        let sync = cache.get("sync").cloned().unwrap_or(Value::Null);
        let private = profile
            .encrypted_private_key
            .as_deref()
            .map(|k| PrivateKey::unwrap(&user, k))
            .transpose()?;
        let keys = Keys::new(user, private.as_ref(), &sync);
        let vault = vault::decrypt_sync(&sync, &keys);
        let secret = |name: &str| {
            cache
                .get(name)
                .and_then(Value::as_str)
                .map(|s| Zeroizing::new(s.to_string()))
        };
        let mut session = Session {
            store: store.clone(),
            profile: profile.clone(),
            client: Client::new(profile.server.clone()),
            keys,
            vault,
            refresh: secret("refresh_token"),
            remember: secret("remember_token"),
            synced_at: cache.get("synced_at").and_then(Value::as_u64),
            sync,
            online: None,
            conflict: None,
            pending: cache
                .get("pending")
                .map(|v| serde_json::from_value(v.clone()))
                .transpose()
                .map_err(|_| CryptoError::Malformed)?
                .unwrap_or_default(),
            aliases: cache
                .get("aliases")
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .unwrap_or_default(),
        };
        session.refresh_local();
        Ok(session)
    }

    /// Signs in again for an unlocked account whose tokens have expired.
    pub fn reconnect(
        &mut self,
        store: &Store,
        password: &str,
        second: Option<SecondFactor<'_>>,
    ) -> Result<(), SessionError> {
        let master = crypto::master_key(password, &self.profile.email, self.profile.kdf)?;
        let hash = crypto::password_hash(&master, password, HashPurpose::Server);
        let remembered;
        let second = match (second, &self.remember) {
            (Some(s), _) => Some(s),
            (None, Some(token)) => {
                remembered = token.clone();
                Some(SecondFactor {
                    provider: TwoFactorProvider::Other(5),
                    token: &remembered,
                    remember: false,
                })
            }
            (None, None) => None,
        };
        let login =
            match self
                .client
                .login(&self.profile.email, &hash, &self.profile.device, second)
            {
                Err(ApiError::TwoFactorRequired(p)) => {
                    self.remember = None;
                    return Err(SessionError::TwoFactorRequired(p));
                }
                other => other?,
            };
        self.online = Some(Online {
            access: login.access_token,
            expires: Instant::now() + Duration::from_secs(login.expires_in),
        });
        self.refresh = Some(login.refresh_token);
        if login.two_factor_token.is_some() {
            self.remember = login.two_factor_token;
        }
        self.persist(store)
    }

    pub fn is_online(&self) -> bool {
        self.online
            .as_ref()
            .is_some_and(|o| o.expires > Instant::now())
    }

    pub fn preserve_pending_on_logout(&self, store: &Store) -> Result<(), SessionError> {
        if !self.pending.is_empty() {
            let plain =
                Zeroizing::new(serde_json::to_vec(&self.pending).map_err(std::io::Error::other)?);
            let sealed = crypto::seal(
                &cache_key(&self.keys.user, &self.profile),
                b"hushjar-logout-queue-v1",
                &plain,
            );
            store.save_logout_queue(&self.profile.id, &sealed)?;
        }
        Ok(())
    }

    /// A valid access token, refreshing it when needed.
    fn token(&mut self) -> Result<Zeroizing<String>, SessionError> {
        if let Some(online) = &self.online
            && online.expires > Instant::now() + Duration::from_secs(30)
        {
            return Ok(online.access.clone());
        }
        let refresh = self.refresh.clone().ok_or(SessionError::SignInRequired)?;
        match self.client.refresh(&refresh) {
            Ok(tokens) => {
                let access = tokens.access_token.clone();
                self.online = Some(Online {
                    access: tokens.access_token,
                    expires: Instant::now() + Duration::from_secs(tokens.expires_in),
                });
                self.refresh = Some(tokens.refresh_token);
                Ok(access)
            }
            Err(ApiError::Unauthorized) => {
                self.refresh = None;
                self.online = None;
                Err(SessionError::SignInRequired)
            }
            Err(other) => Err(other.into()),
        }
    }

    /// A current access token, refreshed first when it is about to expire;
    /// for connections the session does not make itself, such as the
    /// notification [`Listener`](crate::notifications::Listener).
    pub fn access_token(&mut self) -> Result<Zeroizing<String>, SessionError> {
        self.token()
    }

    /// The organisation policies that apply to this user, from the last sync.
    pub fn policies(&self) -> Policies {
        Policies::from_sync(&self.sync)
    }

    /// Runs an authenticated request, retrying once with a fresh token if the
    /// access token was rejected. Never used for requests that create items.
    fn with_token<T>(
        &mut self,
        mut call: impl FnMut(&Client, &str) -> Result<T, ApiError>,
    ) -> Result<T, SessionError> {
        let token = self.token()?;
        match call(&self.client, &token) {
            Err(ApiError::Unauthorized) => {
                self.online = None;
                let token = self.token()?;
                Ok(call(&self.client, &token)?)
            }
            other => Ok(other?),
        }
    }

    pub fn sync(&mut self, store: &Store) -> Result<(), SessionError> {
        let sync = self.with_token(|c, t| c.sync(t))?;
        let sync = self.flush(store, sync)?;
        let private = self
            .profile
            .encrypted_private_key
            .as_deref()
            .map(|k| PrivateKey::unwrap(&self.keys.user, k))
            .transpose()?;
        self.keys = Keys::new(self.keys.user.clone(), private.as_ref(), &sync);
        self.sync = sync;
        self.refresh_local();
        self.synced_at = Some(unix_now());
        self.persist(store)
    }

    /// Writes the encrypted offline copy.
    fn persist(&self, store: &Store) -> Result<(), SessionError> {
        let cache = json!({
            "sync": self.sync,
            "pending": self.pending,
            "aliases": self.aliases,
            "refresh_token": self.refresh.as_deref().map(String::as_str),
            "remember_token": self.remember.as_deref().map(String::as_str),
            "synced_at": self.synced_at,
        });
        let plain = Zeroizing::new(serde_json::to_vec(&cache).map_err(std::io::Error::other)?);
        let sealed = crypto::seal(
            &cache_key(&self.keys.user, &self.profile),
            &cache_aad(&self.profile),
            &plain,
        );
        store.write_cache(&self.profile.id, &sealed)?;
        Ok(())
    }

    /// Saves an item to the encrypted local queue without requiring a token.
    pub fn save(&mut self, store: &Store, item: &Item) -> Result<Item, SessionError> {
        if !item.editable {
            return Err(SessionError::ReadOnly);
        }
        let id = if item.is_new() {
            uuid::Uuid::new_v4().to_string()
        } else {
            let current = self.vault.item(&item.id).ok_or(SessionError::NotFound)?;
            if !current.editable {
                return Err(SessionError::ReadOnly);
            }
            // Its server ID, when `item` still has the local one.
            current.id.clone()
        };
        let body = vault::encrypt_item(item, &self.keys)?;
        let mut after = merged(&item.raw, &body);
        after["id"] = json!(id);
        after["collectionIds"] = json!(item.collection_ids);
        self.queue(
            store,
            Change::new(
                Action::Save,
                &id,
                if item.is_new() {
                    Value::Null
                } else {
                    item.raw.clone()
                },
                after,
                body,
            ),
        )?;
        self.vault.item(&id).cloned().ok_or(SessionError::NotFound)
    }

    pub fn trash(&mut self, store: &Store, id: &str) -> Result<(), SessionError> {
        self.item_action(
            store,
            id,
            Action::Trash,
            json!({"deletedDate":vault::now_iso()}),
        )
    }

    pub fn restore(&mut self, store: &Store, id: &str) -> Result<(), SessionError> {
        self.item_action(store, id, Action::Restore, json!({"deletedDate":null}))
    }

    pub fn delete(&mut self, store: &Store, id: &str) -> Result<(), SessionError> {
        self.item_action(store, id, Action::Delete, Value::Null)
    }

    /// The keys that open this account's items, for export and import.
    pub fn keys(&self) -> &Keys {
        &self.keys
    }

    /// Saves the imported items and folders in one local cache write.
    /// Reuses folders with the same name.
    pub fn import(
        &mut self,
        store: &Store,
        parsed: &ParsedImport,
    ) -> Result<ImportSummary, SessionError> {
        if parsed.items.len() > import::MAX_ITEMS {
            return Err(SessionError::Api(ApiError::Rejected(format!(
                "an import can hold at most {} items; split the file",
                import::MAX_ITEMS
            ))));
        }
        let (body, summary) = import::request(parsed, &self.vault, &self.keys)?;
        let start = self.pending.len();
        let mut ids = Vec::new();
        for folder in body["folders"].as_array().unwrap() {
            if let Some(id) = field_str(folder, "id") {
                ids.push(id.to_owned());
                continue;
            }
            let id = uuid::Uuid::new_v4().to_string();
            let mut after = folder.clone();
            after["id"] = json!(id);
            self.pending.push(Change::new(
                Action::Folder,
                &id,
                Value::Null,
                after,
                folder.clone(),
            ));
            ids.push(id);
        }
        for (entry, mut cipher) in parsed
            .items
            .iter()
            .zip(body["ciphers"].as_array().unwrap().iter().cloned())
        {
            if let Some(index) = entry.folder {
                cipher["folderId"] = json!(ids.get(index));
            }
            let id = uuid::Uuid::new_v4().to_string();
            let mut after = cipher.clone();
            after["id"] = json!(id);
            self.pending
                .push(Change::new(Action::Save, &id, Value::Null, after, cipher));
        }
        if let Err(e) = self.persist(store) {
            self.pending.truncate(start);
            return Err(e);
        }
        self.refresh_local();
        Ok(summary)
    }

    pub fn create_folder(&mut self, store: &Store, name: &str) -> Result<String, SessionError> {
        let id = uuid::Uuid::new_v4().to_string();
        self.folder_action(store, &id, Action::Folder, Some(name))?;
        Ok(id)
    }

    /// Renames a folder. Slashes in the name nest it, as in the clients.
    pub fn rename_folder(
        &mut self,
        store: &Store,
        id: &str,
        name: &str,
    ) -> Result<(), SessionError> {
        if !self.vault.folders.iter().any(|f| f.id == id) {
            return Err(SessionError::NotFound);
        }
        self.folder_action(store, id, Action::Folder, Some(name))
    }

    /// Renames a folder and every folder nested under it: all whose name is
    /// `old_prefix` or starts with `old_prefix/` now start with `new_prefix`.
    /// Returns how many were renamed. Stops at the first failure; folders
    /// already renamed stay renamed.
    pub fn rename_folder_tree(
        &mut self,
        store: &Store,
        old_prefix: &str,
        new_prefix: &str,
    ) -> Result<usize, SessionError> {
        let renames = folder_renames(&self.vault.folders, old_prefix, new_prefix);
        let mut done = 0;
        for (id, name) in &renames {
            self.rename_folder(store, id, name)?;
            done += 1;
        }
        Ok(done)
    }

    /// Deletes a folder. The server keeps its items and leaves them without
    /// a folder (verified against Vaultwarden 1.37.3, whose folder deletion
    /// removes only the folder links). Nested folders are separate folders
    /// and are not deleted.
    pub fn delete_folder(&mut self, store: &Store, id: &str) -> Result<(), SessionError> {
        self.folder_action(store, id, Action::DeleteFolder, None)
    }

    /// Archives an item.
    pub fn archive(&mut self, store: &Store, id: &str) -> Result<(), SessionError> {
        self.item_action(
            store,
            id,
            Action::Archive,
            json!({"archivedDate":vault::now_iso()}),
        )
    }

    /// Takes an item out of the archive.
    pub fn unarchive(&mut self, store: &Store, id: &str) -> Result<(), SessionError> {
        self.item_action(store, id, Action::Unarchive, json!({"archivedDate":null}))
    }

    /// Removes one passkey from a login and saves it; the others are kept
    /// byte for byte. See [`vault::remove_passkey`].
    pub fn remove_passkey(
        &mut self,
        store: &Store,
        item_id: &str,
        credential_id: &str,
    ) -> Result<Item, SessionError> {
        // A local ID the item had before its upload still finds it.
        let item_id = &self.vault.resolve(item_id).to_string();
        let mut item = self
            .vault
            .item(item_id)
            .ok_or(SessionError::NotFound)?
            .clone();
        if !vault::remove_passkey(&mut item, credential_id) {
            return Err(SessionError::NotFound);
        }
        self.save(store, &item)
    }

    /// Moves a personal item into an organisation and its collections,
    /// encrypting it for the organisation (see [`vault::share_body`]).
    pub fn move_to_organization(
        &mut self,
        store: &Store,
        item_id: &str,
        organization_id: &str,
        collection_ids: &[String],
    ) -> Result<Item, SessionError> {
        // A local ID the item had before its upload still finds it.
        let item_id = &self.vault.resolve(item_id).to_string();
        let item = self.vault.item(item_id).ok_or(SessionError::NotFound)?;
        if !item.editable {
            return Err(SessionError::ReadOnly);
        }
        if item.organization_id.is_some() {
            return Err(SessionError::Invalid(
                "this item already belongs to an organisation; change its collections instead"
                    .into(),
            ));
        }
        self.check_collections(organization_id, collection_ids)?;
        let cipher = vault::share_body(item, &self.keys, organization_id)?;
        let body = json!({ "cipher": cipher, "collectionIds": collection_ids });
        let mut after = merged(&item.raw, &body["cipher"]);
        if let Some(list) = after.get_mut("attachments").and_then(Value::as_array_mut) {
            for attachment in list {
                let Some(id) = field_str(attachment, "id") else {
                    continue;
                };
                if let Some(meta) = body["cipher"]["attachments2"].get(id) {
                    if let (Some(old), Some(new)) = (
                        field_str(attachment, "fileName"),
                        field_str(meta, "fileName"),
                    ) && let Ok(data) = store.read_attachment(&self.profile.id, old)
                    {
                        store.write_attachment(&self.profile.id, new, &data)?;
                    }
                    *attachment = merged(attachment, meta);
                }
            }
        }
        after["collectionIds"] = json!(collection_ids);
        self.queue(
            store,
            Change::new(Action::Share, item_id, item.raw.clone(), after, body),
        )?;
        self.vault
            .item(item_id)
            .cloned()
            .ok_or(SessionError::NotFound)
    }

    /// Changes which collections an organisation item is in.
    pub fn set_collections(
        &mut self,
        store: &Store,
        item_id: &str,
        collection_ids: &[String],
    ) -> Result<Item, SessionError> {
        // A local ID the item had before its upload still finds it.
        let item_id = &self.vault.resolve(item_id).to_string();
        let item = self.vault.item(item_id).ok_or(SessionError::NotFound)?;
        let Some(organization) = item.organization_id.clone() else {
            return Err(SessionError::Invalid(
                "this item is personal; move it to an organisation first".into(),
            ));
        };
        self.check_collections(&organization, collection_ids)?;
        self.item_action(
            store,
            item_id,
            Action::Collections,
            json!({"collectionIds":collection_ids}),
        )?;
        self.vault
            .item(item_id)
            .cloned()
            .ok_or(SessionError::NotFound)
    }

    /// Checks that there is at least one collection and that all of them
    /// are in the organisation, before asking the server.
    fn check_collections(&self, organization: &str, ids: &[String]) -> Result<(), SessionError> {
        if ids.is_empty() {
            return Err(SessionError::Invalid(
                "choose at least one collection".into(),
            ));
        }
        let known = |id: &String| {
            self.vault
                .collections
                .iter()
                .any(|c| &c.id == id && c.organization_id == organization)
        };
        if !ids.iter().all(known) {
            return Err(SessionError::Invalid(
                "a chosen collection is not in this organisation; sync and try again".into(),
            ));
        }
        Ok(())
    }

    /// Downloads an attachment and decrypts it.
    ///
    /// The server is asked for a fresh download address (it expires), which
    /// is fetched without the access token. The contents are opened with
    /// the attachment's own key, unwrapped with the item key; attachments
    /// from before per-file keys are opened with the account or
    /// organisation key, as the Bitwarden clients do
    /// (`getDecryptedAttachmentBuffer` in libs/common/src/vault/services/
    /// cipher.service.ts).
    pub fn download_attachment(
        &mut self,
        item_id: &str,
        attachment_id: &str,
    ) -> Result<Zeroizing<Vec<u8>>, SessionError> {
        // A local ID the item had before its upload still finds it.
        let item_id = &self.vault.resolve(item_id).to_string();
        let raw = self
            .vault
            .item(item_id)
            .ok_or(SessionError::NotFound)?
            .raw
            .clone();
        let attachment = field(&raw, "attachments")
            .and_then(Value::as_array)
            .ok_or(SessionError::NotFound)?
            .iter()
            .find(|a| field_str(a, "id") == Some(attachment_id))
            .ok_or(SessionError::NotFound)?;
        let name = field_str(attachment, "fileName").ok_or(ApiError::Decode)?;
        let cached = self.store.read_attachment(&self.profile.id, name);
        let info = if cached.is_ok() {
            Value::Null
        } else {
            self.with_token(|c, t| c.attachment_info(t, item_id, attachment_id))?
        };
        let wrapped = field_str(&info, "key").or_else(|| field_str(attachment, "key"));
        let key = match wrapped {
            Some(wrapped) => vault::item_key(&raw, &self.keys)
                .ok_or(VaultError::MissingKey)?
                .unwrap_key(wrapped)?,
            None => self
                .keys
                .owner(field_str(&raw, "organizationId"))
                .ok_or(VaultError::MissingKey)?
                .clone(),
        };
        if let Ok(data) = cached {
            return Ok(key.decrypt_buffer(&data)?);
        }
        let encrypted = self
            .client
            .download(field_str(&info, "url").ok_or(ApiError::Decode)?)?;
        let plain = key.decrypt_buffer(&encrypted)?;
        self.store
            .write_attachment(&self.profile.id, name, &encrypted)?;
        Ok(plain)
    }

    /// Encrypts a file for offline access and queues its upload.
    ///
    /// A new 64-byte attachment key encrypts the contents and is wrapped
    /// with the item key (or the account or organisation key for items
    /// without one); the file name is encrypted with that same item key,
    /// as in the Bitwarden clients' `saveAttachmentRawWithServer`. The
    /// attachment is registered, then uploaded; if the upload fails the
    /// registration is deleted again.
    pub fn add_attachment(
        &mut self,
        store: &Store,
        item_id: &str,
        file_name: &str,
        bytes: &[u8],
    ) -> Result<Item, SessionError> {
        // A local ID the item had before its upload still finds it.
        let item_id = &self.vault.resolve(item_id).to_string();
        if bytes.len() > MAX_FILE_BYTES {
            return Err(SessionError::FileTooLarge);
        }
        let item = self.vault.item(item_id).ok_or(SessionError::NotFound)?;
        if !item.editable {
            return Err(SessionError::ReadOnly);
        }
        let raw = item.raw.clone();
        let item_key = vault::item_key(&raw, &self.keys).ok_or(VaultError::MissingKey)?;
        let attachment_key = SymmetricKey::generate();
        let encrypted_name = item_key.encrypt_str(file_name);
        let data = attachment_key.encrypt_buffer(bytes);
        let mut body = json!({
            "key": item_key.wrap_key(&attachment_key),
            "fileName": encrypted_name,
            "fileSize": data.len(),
            "adminRequest": false,
        });
        if let Some(revision) = field_str(&raw, "revisionDate") {
            body["lastKnownRevisionDate"] = json!(revision);
        }
        store.write_attachment(&self.profile.id, &encrypted_name, &data)?;
        let mut list = field(&raw, "attachments")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        list.push(json!({"id":uuid::Uuid::new_v4().to_string(),"fileName":encrypted_name,"size":data.len().to_string(),"sizeName":format!("{} bytes",data.len()),"key":body["key"]}));
        let after = merged(&raw, &json!({"attachments":list}));
        self.queue(
            store,
            Change::new(Action::AddFile, item_id, raw, after, body),
        )?;
        self.vault
            .item(item_id)
            .cloned()
            .ok_or(SessionError::NotFound)
    }

    fn push_file(
        &mut self,
        store: &Store,
        ch: &Change,
        token: &str,
    ) -> Result<Value, SessionError> {
        let item_id = &ch.id;
        let body = &ch.body;
        let encrypted_name = field_str(body, "fileName").ok_or(ApiError::Decode)?;
        let data = store.read_attachment(&self.profile.id, encrypted_name)?;
        let reply = self.client.create_attachment(token, item_id, body)?;
        let attachment_id = field_str(&reply, "attachmentId")
            .ok_or(ApiError::Decode)?
            .to_string();
        let uploaded = (|| -> Result<(), SessionError> {
            let target = FileUpload::from_reply(&reply)?;
            Ok(match target {
                FileUpload::Direct => self.client.upload_attachment(
                    token,
                    item_id,
                    &attachment_id,
                    encrypted_name,
                    &data,
                ),
                FileUpload::Azure(url) => self.client.upload_azure(&url, &data),
            }?)
        })();
        if let Err(error) = uploaded {
            // Best effort: do not leave an attachment without contents.
            if self
                .client
                .delete_attachment(token, item_id, &attachment_id)
                .is_err()
            {
                return Err(SessionError::SaveUncertain);
            }
            return Err(error);
        }
        Ok(Value::Null)
    }

    /// Deletes an attachment from an item.
    pub fn delete_attachment(
        &mut self,
        store: &Store,
        item_id: &str,
        attachment_id: &str,
    ) -> Result<(), SessionError> {
        // A local ID the item had before its upload still finds it.
        let item_id = &self.vault.resolve(item_id).to_string();
        let item = self.vault.item(item_id).ok_or(SessionError::NotFound)?;
        if !item.editable {
            return Err(SessionError::ReadOnly);
        }
        let mut list = field(&item.raw, "attachments")
            .and_then(Value::as_array)
            .cloned()
            .ok_or(SessionError::NotFound)?;
        let index = list
            .iter()
            .position(|a| field_str(a, "id") == Some(attachment_id))
            .ok_or(SessionError::NotFound)?;
        let removed = list.remove(index);
        let after = merged(&item.raw, &json!({"attachments":list}));
        self.queue(
            store,
            Change::new(
                Action::DeleteFile,
                item_id,
                item.raw.clone(),
                after,
                json!({"attachmentId":attachment_id,"fileName":removed["fileName"]}),
            ),
        )
    }

    /// The share link for a saved Send, or `None` if it has no access id
    /// yet or its key could not be decrypted.
    pub fn send_link(&self, send: &SendEntry) -> Option<String> {
        if send.access_id.is_empty() {
            return None;
        }
        let key = send.key.as_ref()?;
        Some(
            self.profile
                .server
                .send_link(&send.access_id, key.material()),
        )
    }

    /// Replaces or adds one Send in the stored sync data and the vault.
    fn apply_send(&mut self, store: &Store, raw: Value) -> Result<SendEntry, SessionError> {
        let id = field_str(&raw, "id").unwrap_or_default().to_string();
        if let Some(sync) = self.sync.as_object_mut() {
            let key = sync
                .keys()
                .find(|k| k.eq_ignore_ascii_case("sends"))
                .cloned()
                .unwrap_or_else(|| "sends".into());
            let list = sync.entry(key).or_insert_with(|| json!([]));
            if let Some(list) = list.as_array_mut() {
                match list
                    .iter_mut()
                    .find(|s| field_str(s, "id") == Some(id.as_str()))
                {
                    Some(slot) => *slot = raw.clone(),
                    None => list.push(raw.clone()),
                }
            }
        }
        let entry = send::decrypt_send(&raw, &self.keys.user);
        match self.vault.sends.iter_mut().find(|s| s.id == id) {
            Some(slot) => *slot = entry.clone(),
            None => self.vault.sends.push(entry.clone()),
        }
        self.persist(store)?;
        Ok(entry)
    }

    /// Saves a new or edited text Send, or edits a file Send's settings,
    /// and returns the server's copy. `password` sets a new access
    /// password; `None` keeps the current one (see
    /// [`Session::remove_send_password`]).
    ///
    /// A new Send is posted once: a lost reply gives
    /// [`SessionError::SaveUncertain`]. New file Sends use
    /// [`Session::create_file_send`].
    pub fn save_send(
        &mut self,
        store: &Store,
        send: &SendEntry,
        password: Option<&str>,
    ) -> Result<SendEntry, SessionError> {
        let body = send::encrypt_send(send, &self.keys.user, password)?;
        let reply = if send.is_new() {
            if send.kind != SendKind::Text {
                return Err(VaultError::ReadOnlyType.into());
            }
            let token = self.token()?;
            match self.client.create_send(&token, &body) {
                Ok(reply) => reply,
                Err(ApiError::Network(_)) | Err(ApiError::Decode) => {
                    return Err(SessionError::SaveUncertain);
                }
                Err(other) => return Err(other.into()),
            }
        } else {
            let id = send.id.clone();
            self.with_token(|c, t| c.update_send(t, &id, &body))?
        };
        self.apply_send(store, reply)
    }

    /// Creates a file Send: registers it with the encrypted file's length,
    /// then uploads the file encrypted with the Send's key. If the upload
    /// fails, the Send is deleted again. Returns the server's copy.
    pub fn create_file_send(
        &mut self,
        store: &Store,
        send: &SendEntry,
        file_name: &str,
        bytes: &[u8],
        password: Option<&str>,
    ) -> Result<SendEntry, SessionError> {
        if bytes.len() > MAX_FILE_BYTES {
            return Err(SessionError::FileTooLarge);
        }
        if !send.is_new() || send.kind != SendKind::File {
            return Err(VaultError::ReadOnlyType.into());
        }
        let mut send = send.clone();
        send.file = Some(SendFile {
            id: String::new(),
            file_name: file_name.to_string(),
            size: 0,
            size_name: String::new(),
        });
        let mut body = send::encrypt_send(&send, &self.keys.user, password)?;
        let key = send
            .key
            .as_ref()
            .ok_or(VaultError::MissingKey)?
            .cipher_key();
        let data = key.encrypt_buffer(bytes);
        body["fileLength"] = json!(data.len());
        let encrypted_name = body["file"]["fileName"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let token = self.token()?;
        let reply = match self.client.create_file_send(&token, &body) {
            Ok(reply) => reply,
            Err(ApiError::Network(_)) | Err(ApiError::Decode) => {
                return Err(SessionError::SaveUncertain);
            }
            Err(other) => return Err(other.into()),
        };
        let created = field(&reply, "sendResponse")
            .cloned()
            .ok_or(ApiError::Decode)?;
        let send_id = field_str(&created, "id")
            .ok_or(ApiError::Decode)?
            .to_string();
        let file_id = field(&created, "file")
            .and_then(|f| field_str(f, "id"))
            .ok_or(ApiError::Decode)?
            .to_string();
        let uploaded = FileUpload::from_reply(&reply).and_then(|target| match target {
            FileUpload::Direct => {
                self.client
                    .upload_send_file(&token, &send_id, &file_id, &encrypted_name, &data)
            }
            FileUpload::Azure(url) => self.client.upload_azure(&url, &data),
        });
        if let Err(error) = uploaded {
            let _ = self.with_token(|c, t| c.delete_send(t, &send_id));
            return Err(error.into());
        }
        self.apply_send(store, created)
    }

    /// Clears a Send's access password.
    pub fn remove_send_password(
        &mut self,
        store: &Store,
        id: &str,
    ) -> Result<SendEntry, SessionError> {
        let reply = self.with_token(|c, t| c.remove_send_password(t, id))?;
        self.apply_send(store, reply)
    }

    /// Deletes a Send at once, before its deletion date.
    pub fn delete_send(&mut self, store: &Store, id: &str) -> Result<(), SessionError> {
        self.with_token(|c, t| c.delete_send(t, id))?;
        if let Some(list) = self
            .sync
            .as_object_mut()
            .and_then(|o| o.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case("sends")))
            .and_then(|(_, v)| v.as_array_mut())
        {
            list.retain(|s| field_str(s, "id") != Some(id));
        }
        self.vault.sends.retain(|s| s.id != id);
        self.persist(store)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_folders_follow_a_rename() {
        let folder = |id: &str, name: &str| vault::Folder {
            id: id.into(),
            name: name.into(),
        };
        let folders = [
            folder("1", "Work"),
            folder("2", "Work/Clients"),
            folder("3", "Work/Clients/Acme"),
            folder("4", "Workshop"),
            folder("5", "Home/Work"),
        ];
        let renames = folder_renames(&folders, "Work", "Jobs/Old");
        assert_eq!(
            renames,
            [
                ("1".to_string(), "Jobs/Old".to_string()),
                ("2".to_string(), "Jobs/Old/Clients".to_string()),
                ("3".to_string(), "Jobs/Old/Clients/Acme".to_string()),
            ]
        );
    }

    #[test]
    fn a_missing_archive_endpoint_reads_as_unsupported() {
        assert!(matches!(
            archive_error(SessionError::Api(ApiError::NotFound)),
            SessionError::ArchiveUnsupported
        ));
        assert!(matches!(
            archive_error(SessionError::ReadOnly),
            SessionError::ReadOnly
        ));
    }
}
