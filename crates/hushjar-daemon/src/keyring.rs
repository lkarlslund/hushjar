//! The system keyring, for the secrets hushjar-core keeps out of the data
//! folder (see `hushjar_core::keyring`): the Secret Service on Linux
//! (KWallet, GNOME Keyring, KeePassXC), the Credential Manager on Windows
//! and the login Keychain on macOS. Each is opened by the user's login.
//!
//! [`system`] gives `None` where there is none (Android, and Linux inside
//! Flatpak, whose sandbox only offers the Secret portal); the app then
//! cannot keep a PIN across restarts.

use std::sync::Arc;

use hushjar_core::keyring::Keyring;

/// The system keyring, where the platform has one.
/// Whether this runs inside a Flatpak sandbox, where the keyring is reached
/// through a portal instead.
#[cfg(target_os = "linux")]
fn in_flatpak() -> bool {
    std::path::Path::new("/.flatpak-info").exists()
}

#[cfg(target_os = "linux")]
pub fn system() -> Option<Arc<dyn Keyring>> {
    (!in_flatpak()).then(|| Arc::new(imp::SecretService) as Arc<dyn Keyring>)
}

#[cfg(any(windows, target_os = "macos"))]
pub fn system() -> Option<Arc<dyn Keyring>> {
    Some(Arc::new(imp::System))
}

#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
pub fn system() -> Option<Arc<dyn Keyring>> {
    None
}

/// The account name or label a secret is filed under, for the user who
/// looks in the keyring's own app.
#[cfg(any(target_os = "linux", windows, target_os = "macos"))]
fn label(name: &str) -> String {
    format!("Hushjar ({name})")
}

#[cfg(target_os = "linux")]
mod imp {
    //! The freedesktop.org Secret Service API over D-Bus:
    //! <https://specifications.freedesktop.org/secret-service-spec/latest/>.
    //! Secrets travel over the session bus with the "plain" algorithm; the
    //! bus only connects processes of the same user, who could read the
    //! keyring anyway.
    use std::collections::HashMap;
    use std::io;

    use futures_lite::StreamExt;
    use hushjar_core::keyring::Keyring;
    use zbus::zvariant::{ObjectPath, OwnedObjectPath, OwnedValue, Value};
    use zbus::{Connection, Proxy};
    use zeroize::Zeroizing;

    const BUS: &str = "org.freedesktop.secrets";
    const PATH: &str = "/org/freedesktop/secrets";
    /// KDE's keyring daemon (ksecretd), which provides the Secret Service
    /// but is only started on demand under this name.
    const KDE_BUS: &str = "org.kde.secretservicecompat";

    /// A secret as the Secret Service sends it: session, parameters,
    /// value, content type.
    type Secret = (OwnedObjectPath, Vec<u8>, Vec<u8>, String);

    pub struct SecretService;

    fn err(error: impl std::fmt::Display) -> io::Error {
        io::Error::other(format!("Secret Service: {error}"))
    }

    /// The attributes that find one Hushjar secret.
    fn attributes(name: &str) -> HashMap<&str, &str> {
        HashMap::from([("application", crate::APP_ID), ("hushjar-secret", name)])
    }

    fn is_root(path: &ObjectPath<'_>) -> bool {
        path.as_str() == "/"
    }

    struct Session {
        connection: Connection,
        service: Proxy<'static>,
        session: OwnedObjectPath,
    }

    impl Session {
        async fn open() -> io::Result<Self> {
            let connection = Connection::session().await.map_err(err)?;
            start_service(&connection).await?;
            let service = Proxy::new(&connection, BUS, PATH, "org.freedesktop.Secret.Service")
                .await
                .map_err(err)?;
            let (_, session): (OwnedValue, OwnedObjectPath) = service
                .call("OpenSession", &("plain", Value::from("")))
                .await
                .map_err(err)?;
            Ok(Self {
                connection,
                service,
                session,
            })
        }

        async fn proxy(
            &self,
            path: &ObjectPath<'_>,
            interface: &'static str,
        ) -> io::Result<Proxy<'static>> {
            Proxy::new(&self.connection, BUS, path.to_owned(), interface)
                .await
                .map_err(err)
        }

        /// Runs a prompt (the keyring asking for its password, or to
        /// confirm) and waits for the answer.
        async fn prompt(&self, path: &ObjectPath<'_>) -> io::Result<OwnedValue> {
            let prompt = self.proxy(path, "org.freedesktop.Secret.Prompt").await?;
            let mut completed = prompt.receive_signal("Completed").await.map_err(err)?;
            prompt
                .call::<_, _, ()>("Prompt", &("",))
                .await
                .map_err(err)?;
            let message = completed
                .next()
                .await
                .ok_or_else(|| err("the prompt went away"))?;
            let (dismissed, result): (bool, OwnedValue) =
                message.body().deserialize().map_err(err)?;
            if dismissed {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "the keyring was not opened",
                ));
            }
            Ok(result)
        }

        /// Unlocks the given objects, asking the user when needed.
        async fn unlock(&self, objects: &[OwnedObjectPath]) -> io::Result<()> {
            if objects.is_empty() {
                return Ok(());
            }
            let (_, prompt): (Vec<OwnedObjectPath>, OwnedObjectPath) = self
                .service
                .call("Unlock", &(objects,))
                .await
                .map_err(err)?;
            if !is_root(&prompt) {
                self.prompt(&prompt).await?;
            }
            Ok(())
        }

        /// The items holding the secret `name`, unlocked.
        async fn find(&self, name: &str) -> io::Result<Vec<OwnedObjectPath>> {
            let (mut unlocked, locked): (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) = self
                .service
                .call("SearchItems", &(attributes(name),))
                .await
                .map_err(err)?;
            self.unlock(&locked).await?;
            unlocked.extend(locked);
            Ok(unlocked)
        }

        async fn store(&self, name: &str, secret: &[u8]) -> io::Result<()> {
            let collection = self.default_collection().await?;
            self.unlock(std::slice::from_ref(&collection)).await?;
            let collection = self
                .proxy(&collection, "org.freedesktop.Secret.Collection")
                .await?;
            let properties = HashMap::from([
                (
                    "org.freedesktop.Secret.Item.Label",
                    Value::from(super::label(name)),
                ),
                (
                    "org.freedesktop.Secret.Item.Attributes",
                    Value::from(attributes(name)),
                ),
            ]);
            let value: Secret = (
                self.session.clone(),
                Vec::new(),
                secret.to_vec(),
                "application/octet-stream".into(),
            );
            let (item, prompt): (OwnedObjectPath, OwnedObjectPath) = collection
                .call("CreateItem", &(properties, value, true))
                .await
                .map_err(err)?;
            if is_root(&item) && !is_root(&prompt) {
                self.prompt(&prompt).await?;
            }
            Ok(())
        }

        /// The default keyring, created as libsecret does when there is
        /// none yet (the keyring asks for its new password).
        async fn default_collection(&self) -> io::Result<OwnedObjectPath> {
            let collection: OwnedObjectPath = self
                .service
                .call("ReadAlias", &("default",))
                .await
                .map_err(err)?;
            if !is_root(&collection) {
                return Ok(collection);
            }
            let properties = HashMap::from([(
                "org.freedesktop.Secret.Collection.Label",
                Value::from("Login"),
            )]);
            let (collection, prompt): (OwnedObjectPath, OwnedObjectPath) = self
                .service
                .call("CreateCollection", &(properties, "default"))
                .await
                .map_err(err)?;
            if !is_root(&collection) {
                return Ok(collection);
            }
            if is_root(&prompt) {
                return Err(err("there is no default keyring"));
            }
            let created = self.prompt(&prompt).await?;
            OwnedObjectPath::try_from(created).map_err(err)
        }

        async fn load(&self, name: &str) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
            let Some(item) = self.find(name).await?.into_iter().next() else {
                return Ok(None);
            };
            let item = self.proxy(&item, "org.freedesktop.Secret.Item").await?;
            let (_, _, value, _): Secret = item
                .call("GetSecret", &(&self.session,))
                .await
                .map_err(err)?;
            Ok(Some(Zeroizing::new(value)))
        }

        async fn delete(&self, name: &str) -> io::Result<()> {
            for item in self.find(name).await? {
                let item = self.proxy(&item, "org.freedesktop.Secret.Item").await?;
                let prompt: OwnedObjectPath = item.call("Delete", &()).await.map_err(err)?;
                if !is_root(&prompt) {
                    self.prompt(&prompt).await?;
                }
            }
            Ok(())
        }

        async fn close(self) {
            if let Ok(session) = self
                .proxy(&self.session, "org.freedesktop.Secret.Session")
                .await
            {
                let _ = session.call::<_, _, ()>("Close", &()).await;
            }
        }
    }

    /// Makes sure the Secret Service runs. Most keyrings are started on
    /// demand under its own name; KDE's only under another.
    async fn start_service(connection: &Connection) -> io::Result<()> {
        let bus = zbus::fdo::DBusProxy::new(connection).await.map_err(err)?;
        let has = |name: &'static str| {
            let bus = bus.clone();
            async move {
                let name = zbus::names::BusName::try_from(name).map_err(err)?;
                bus.name_has_owner(name).await.map_err(err)
            }
        };
        if has(BUS).await? {
            return Ok(());
        }
        let activatable = bus.list_activatable_names().await.map_err(err)?;
        let is_activatable = |name: &str| activatable.iter().any(|n| n.as_str() == name);
        if is_activatable(BUS) {
            return Ok(());
        }
        if is_activatable(KDE_BUS) {
            let name = zbus::names::WellKnownName::try_from(KDE_BUS).map_err(err)?;
            bus.start_service_by_name(name, 0).await.map_err(err)?;
            if has(BUS).await? {
                return Ok(());
            }
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no Secret Service (such as KWallet or GNOME Keyring) is running",
        ))
    }

    /// Runs one operation in its own session.
    fn with_session<T>(operation: impl AsyncFnOnce(&Session) -> io::Result<T>) -> io::Result<T> {
        zbus::block_on(async {
            let session = Session::open().await?;
            let result = operation(&session).await;
            session.close().await;
            result
        })
    }

    impl Keyring for SecretService {
        fn store(&self, name: &str, secret: &[u8]) -> io::Result<()> {
            with_session(async |s| s.store(name, secret).await)
        }

        fn load(&self, name: &str) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
            with_session(async |s| s.load(name).await)
        }

        fn delete(&self, name: &str) -> io::Result<()> {
            with_session(async |s| s.delete(name).await)
        }
    }
}

#[cfg(windows)]
// The Credential Manager is only reachable through its C API.
#[allow(unsafe_code)]
mod imp {
    //! The Windows Credential Manager: generic credentials, kept on this
    //! machine only and encrypted for the user by Windows (DPAPI).
    use std::io;
    use std::ptr;

    use hushjar_core::keyring::Keyring;
    use windows_sys::Win32::Foundation::ERROR_NOT_FOUND;
    use windows_sys::Win32::Security::Credentials::{
        CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredFree,
        CredReadW, CredWriteW,
    };
    use zeroize::Zeroizing;

    pub struct System;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(Some(0)).collect()
    }

    fn target(name: &str) -> Vec<u16> {
        wide(&format!("{}/{name}", crate::APP_ID))
    }

    impl Keyring for System {
        fn store(&self, name: &str, secret: &[u8]) -> io::Result<()> {
            let mut target = target(name);
            let mut user = wide(&super::label(name));
            let mut blob = Zeroizing::new(secret.to_vec());
            // SAFETY: every pointer refers to a live buffer for the call;
            // the rest of the structure is zero, which the API accepts.
            let ok = unsafe {
                let mut credential: CREDENTIALW = std::mem::zeroed();
                credential.Type = CRED_TYPE_GENERIC;
                credential.TargetName = target.as_mut_ptr();
                credential.UserName = user.as_mut_ptr();
                credential.CredentialBlobSize = blob.len() as u32;
                credential.CredentialBlob = blob.as_mut_ptr();
                credential.Persist = CRED_PERSIST_LOCAL_MACHINE;
                CredWriteW(&credential, 0)
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        fn load(&self, name: &str) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
            let target = target(name);
            let mut credential: *mut CREDENTIALW = ptr::null_mut();
            // SAFETY: the target is NUL-terminated; on success Windows
            // allocates the credential, which is freed below.
            let ok = unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut credential) };
            if ok == 0 {
                let error = io::Error::last_os_error();
                return match error.raw_os_error() {
                    Some(code) if code as u32 == ERROR_NOT_FOUND => Ok(None),
                    _ => Err(error),
                };
            }
            // SAFETY: CredReadW succeeded, so `credential` points to a
            // credential whose blob has the given size.
            unsafe {
                let c = &*credential;
                let blob = if c.CredentialBlob.is_null() {
                    &[][..]
                } else {
                    std::slice::from_raw_parts(c.CredentialBlob, c.CredentialBlobSize as usize)
                };
                let secret = Zeroizing::new(blob.to_vec());
                CredFree(credential.cast());
                Ok(Some(secret))
            }
        }

        fn delete(&self, name: &str) -> io::Result<()> {
            let target = target(name);
            // SAFETY: the target is NUL-terminated.
            let ok = unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) };
            if ok == 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error().map(|c| c as u32) != Some(ERROR_NOT_FOUND) {
                    return Err(error);
                }
            }
            Ok(())
        }
    }
}

#[cfg(target_os = "macos")]
// The Keychain is only reachable through the Security framework's C API.
#[allow(unsafe_code)]
mod imp {
    //! The login Keychain: generic passwords filed under the app ID. The
    //! Keychain may ask the user to allow access, for example after an
    //! update changes the app's signature.
    use std::io;
    use std::ptr;

    use core_foundation::base::{CFType, CFTypeRef, TCFType};
    use core_foundation::boolean::CFBoolean;
    use core_foundation::data::{CFData, CFDataRef};
    use core_foundation::dictionary::{CFDictionary, CFDictionaryRef};
    use core_foundation::string::{CFString, CFStringRef};
    use hushjar_core::keyring::Keyring;
    use zeroize::Zeroizing;

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        static kSecClass: CFStringRef;
        static kSecClassGenericPassword: CFStringRef;
        static kSecAttrService: CFStringRef;
        static kSecAttrAccount: CFStringRef;
        static kSecAttrLabel: CFStringRef;
        static kSecValueData: CFStringRef;
        static kSecReturnData: CFStringRef;
        static kSecMatchLimit: CFStringRef;
        static kSecMatchLimitOne: CFStringRef;
        fn SecItemAdd(attributes: CFDictionaryRef, result: *mut CFTypeRef) -> i32;
        fn SecItemCopyMatching(query: CFDictionaryRef, result: *mut CFTypeRef) -> i32;
        fn SecItemDelete(query: CFDictionaryRef) -> i32;
    }

    const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;

    pub struct System;

    fn key(k: CFStringRef) -> CFString {
        // SAFETY: the Security framework's constants live for the process.
        unsafe { CFString::wrap_under_get_rule(k) }
    }

    fn err(status: i32) -> io::Error {
        io::Error::other(format!("Keychain error {status}"))
    }

    /// The attributes that find one Hushjar secret, plus `extra`.
    fn query(name: &str, extra: &[(CFString, CFType)]) -> CFDictionary<CFString, CFType> {
        // SAFETY: as in `key`.
        let mut pairs = unsafe {
            vec![
                (key(kSecClass), key(kSecClassGenericPassword).as_CFType()),
                (
                    key(kSecAttrService),
                    CFString::new(crate::APP_ID).as_CFType(),
                ),
                (key(kSecAttrAccount), CFString::new(name).as_CFType()),
            ]
        };
        pairs.extend(extra.iter().cloned());
        CFDictionary::from_CFType_pairs(&pairs)
    }

    impl Keyring for System {
        fn store(&self, name: &str, secret: &[u8]) -> io::Result<()> {
            self.delete(name)?;
            // SAFETY: as in `key`.
            let extra = unsafe {
                [
                    (
                        key(kSecAttrLabel),
                        CFString::new(&super::label(name)).as_CFType(),
                    ),
                    (key(kSecValueData), CFData::from_buffer(secret).as_CFType()),
                ]
            };
            let attributes = query(name, &extra);
            // SAFETY: the dictionary is valid; no result is asked for.
            match unsafe { SecItemAdd(attributes.as_concrete_TypeRef(), ptr::null_mut()) } {
                0 => Ok(()),
                status => Err(err(status)),
            }
        }

        fn load(&self, name: &str) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
            // SAFETY: as in `key`.
            let extra = unsafe {
                [
                    (key(kSecReturnData), CFBoolean::true_value().as_CFType()),
                    (key(kSecMatchLimit), key(kSecMatchLimitOne).as_CFType()),
                ]
            };
            let query = query(name, &extra);
            let mut result: CFTypeRef = ptr::null();
            // SAFETY: the dictionary is valid; on success `result` is a
            // CFData we own.
            match unsafe { SecItemCopyMatching(query.as_concrete_TypeRef(), &mut result) } {
                0 if !result.is_null() => {
                    let data = unsafe { CFData::wrap_under_create_rule(result as CFDataRef) };
                    Ok(Some(Zeroizing::new(data.bytes().to_vec())))
                }
                0 | ERR_SEC_ITEM_NOT_FOUND => Ok(None),
                status => Err(err(status)),
            }
        }

        fn delete(&self, name: &str) -> io::Result<()> {
            let query = query(name, &[]);
            // SAFETY: the dictionary is valid.
            match unsafe { SecItemDelete(query.as_concrete_TypeRef()) } {
                0 | ERR_SEC_ITEM_NOT_FOUND => Ok(()),
                status => Err(err(status)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    /// Stores, reads and removes a secret in the real system keyring. It
    /// writes to the user's keyring, so it only runs when asked for:
    /// `cargo test -p hushjar keyring -- --ignored`, best inside a
    /// throwaway session such as `dbus-run-session`.
    #[test]
    #[ignore = "uses the system keyring"]
    fn round_trip_in_the_system_keyring() {
        let keyring = super::system().expect("a system keyring");
        let name = format!("test/{}", std::process::id());
        keyring.store(&name, b"first").unwrap();
        keyring.store(&name, b"second secret").unwrap();
        assert_eq!(
            keyring.load(&name).unwrap().as_deref().map(|v| &v[..]),
            Some(&b"second secret"[..])
        );
        keyring.delete(&name).unwrap();
        assert!(keyring.load(&name).unwrap().is_none());
        keyring.delete(&name).unwrap();
    }
}
