//! Parsing the app's keys and signing with them.

use std::fmt;

use signature::{Signer, Verifier};
use ssh_key::encoding::Encode;
use ssh_key::private::KeypairData;
use ssh_key::{HashAlg, PrivateKey};

use crate::AgentKey;
use crate::proto::{SSH_AGENT_RSA_SHA2_256, SSH_AGENT_RSA_SHA2_512};

/// Largest private key text accepted (VaultGoblin
/// `internal/sshagent/key.go:22`).
const MAX_PRIVATE_KEY_LEN: usize = 64 << 10;
/// RSA modulus sizes accepted. The lower bound is OpenSSH's own minimum
/// (`ssh-keygen -t rsa -b 1024` is accepted), so keys the OpenSSH tools can
/// make are all servable; 1024-bit RSA is weak and only exists for old
/// vault entries.
const RSA_MIN_BITS: usize = 1024;
const RSA_MAX_BITS: usize = 8192;
/// DSA parameter sizes accepted. An `ssh-dss` signature is two fixed 20-byte
/// components (RFC 4253 §6.6), so only the 1024-bit p / 160-bit q pair can be
/// signed with; it is also the only size OpenSSH ever used for DSA.
const DSA_P_BITS: usize = 1024;
const DSA_Q_BITS: usize = 160;

/// A key from the [`crate::KeySource`] that parsed and is of a supported type.
pub(crate) struct LoadedKey {
    pub(crate) id: String,
    pub(crate) name: String,
    /// The public key blob, as sent to clients.
    pub(crate) blob: Vec<u8>,
    pub(crate) fingerprint: String,
    private: PrivateKey,
}

impl fmt::Debug for LoadedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoadedKey")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

/// The signature algorithm chosen for a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SignAlgorithm {
    /// Ed25519, ECDSA and DSA: the key type decides.
    Native,
    /// SHA-1 `ssh-rsa`, for servers that do not offer the SHA-2 variants.
    RsaSha1,
    RsaSha256,
    RsaSha512,
}

impl LoadedKey {
    /// Parses a key. Returns `None` for keys that are encrypted, of an
    /// unsupported type or out of the accepted size range.
    pub(crate) fn load(key: &AgentKey) -> Option<LoadedKey> {
        let text = key.private_key_openssh.trim();
        if text.is_empty() || text.len() > MAX_PRIVATE_KEY_LEN {
            return None;
        }
        // from_openssh checks that the public key in the file header matches
        // the one in the private section.
        let private = PrivateKey::from_openssh(text).ok()?;
        if private.is_encrypted() {
            return None;
        }
        match private.key_data() {
            KeypairData::Ed25519(_) | KeypairData::Ecdsa(_) => {}
            KeypairData::Rsa(rsa) => {
                let bits = modulus_bits(rsa.public().n().as_positive_bytes()?);
                if !(RSA_MIN_BITS..=RSA_MAX_BITS).contains(&bits) {
                    return None;
                }
            }
            KeypairData::Dsa(dsa) => {
                let public = dsa.public();
                if modulus_bits(public.p().as_positive_bytes()?) != DSA_P_BITS
                    || modulus_bits(public.q().as_positive_bytes()?) != DSA_Q_BITS
                {
                    return None;
                }
            }
            _ => return None,
        }
        let public = private.public_key();
        let blob = public.key_data().encode_vec().ok()?;
        let fingerprint = public.fingerprint(HashAlg::Sha256).to_string();
        Some(LoadedKey {
            id: key.id.clone(),
            name: key.name.clone(),
            blob,
            fingerprint,
            private,
        })
    }

    /// Picks the signature algorithm for the request's flags. Ed25519, ECDSA
    /// and DSA take no flags. RSA takes exactly one of the SHA-2 flags, or no
    /// flag at all, which is the SHA-1 `ssh-rsa` signature OpenSSH clients ask
    /// for when the server does not offer `rsa-sha2-256`/`rsa-sha2-512`
    /// (draft-miller-ssh-agent §4.5.1). Both SHA-2 flags together, or any other
    /// flag, is refused.
    pub(crate) fn algorithm(&self, flags: u32) -> Option<SignAlgorithm> {
        match self.private.key_data() {
            KeypairData::Ed25519(_) | KeypairData::Ecdsa(_) | KeypairData::Dsa(_) if flags == 0 => {
                Some(SignAlgorithm::Native)
            }
            KeypairData::Rsa(_) => match flags {
                0 => Some(SignAlgorithm::RsaSha1),
                SSH_AGENT_RSA_SHA2_256 => Some(SignAlgorithm::RsaSha256),
                SSH_AGENT_RSA_SHA2_512 => Some(SignAlgorithm::RsaSha512),
                _ => None,
            },
            _ => None,
        }
    }

    /// Signs `data` and returns the encoded signature (`string algorithm,
    /// string blob`). The signature is checked against the public key before
    /// it is returned, which catches a private key that does not belong to
    /// its public key and faults during signing.
    pub(crate) fn sign(&self, data: &[u8], algorithm: SignAlgorithm) -> Option<Vec<u8>> {
        let signature = match (self.private.key_data(), algorithm) {
            // `hash: None` is the SHA-1 `ssh-rsa` signature: ssh-key signs it
            // with PKCS#1 v1.5 SHA-1 and names the result `ssh-rsa`
            // (signature.rs:715 and algorithm.rs:211).
            (KeypairData::Rsa(rsa), SignAlgorithm::RsaSha1) => {
                (rsa, None::<HashAlg>).try_sign(data).ok()?
            }
            (KeypairData::Rsa(rsa), SignAlgorithm::RsaSha256) => {
                (rsa, Some(HashAlg::Sha256)).try_sign(data).ok()?
            }
            (KeypairData::Rsa(rsa), SignAlgorithm::RsaSha512) => {
                (rsa, Some(HashAlg::Sha512)).try_sign(data).ok()?
            }
            (
                KeypairData::Ed25519(_) | KeypairData::Ecdsa(_) | KeypairData::Dsa(_),
                SignAlgorithm::Native,
            ) => self.private.key_data().try_sign(data).ok()?,
            _ => return None,
        };
        self.private
            .public_key()
            .key_data()
            .verify(data, &signature)
            .ok()?;
        signature.encode_vec().ok()
    }
}

/// Bit length of a big-endian positive integer without leading zero bytes.
fn modulus_bits(bytes: &[u8]) -> usize {
    match bytes.first() {
        Some(first) => bytes.len() * 8 - first.leading_zeros() as usize,
        None => 0,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;

    use ssh_key::private::RsaKeypair;
    use ssh_key::rand_core::UnwrapErr;
    use ssh_key::{Algorithm, EcdsaCurve, LineEnding, Signature};

    use super::*;
    use crate::Zeroizing;

    fn rng() -> UnwrapErr<getrandom::SysRng> {
        UnwrapErr(getrandom::SysRng)
    }

    /// One key of every type the agent serves, made once for the test binary:
    /// RSA and DSA generation is slow in debug builds.
    struct AllKeys {
        rsa_1024: PrivateKey,
        rsa_2048: PrivateKey,
        ecdsa_p256: PrivateKey,
        ecdsa_p384: PrivateKey,
        ecdsa_p521: PrivateKey,
        ed25519: PrivateKey,
        dsa: PrivateKey,
    }

    fn keys() -> &'static AllKeys {
        static KEYS: OnceLock<AllKeys> = OnceLock::new();
        KEYS.get_or_init(|| {
            let ecdsa = |curve| PrivateKey::random(&mut rng(), Algorithm::Ecdsa { curve }).unwrap();
            let rsa = |bits| {
                let rsa = RsaKeypair::random(&mut rng(), bits).unwrap();
                PrivateKey::new(KeypairData::from(rsa), "rsa").unwrap()
            };
            AllKeys {
                rsa_1024: rsa(1024),
                rsa_2048: rsa(2048),
                ecdsa_p256: ecdsa(EcdsaCurve::NistP256),
                ecdsa_p384: ecdsa(EcdsaCurve::NistP384),
                ecdsa_p521: ecdsa(EcdsaCurve::NistP521),
                ed25519: PrivateKey::random(&mut rng(), Algorithm::Ed25519).unwrap(),
                dsa: PrivateKey::random(&mut rng(), Algorithm::Dsa).unwrap(),
            }
        })
    }

    fn agent_key(key: &PrivateKey) -> AgentKey {
        AgentKey {
            id: "id".into(),
            name: "name".into(),
            private_key_openssh: Zeroizing::new(
                key.to_openssh(LineEnding::LF).unwrap().to_string(),
            ),
        }
    }

    /// Loads `key`, asks for `flags`, signs and checks the answer: the
    /// algorithm named on the wire, and that the signature verifies with the
    /// public key.
    fn signs(key: &PrivateKey, flags: u32, algorithm: SignAlgorithm, name: &str) {
        let loaded = LoadedKey::load(&agent_key(key)).expect("the key loads");
        assert_eq!(loaded.algorithm(flags), Some(algorithm), "flag {flags}");
        let data = b"data to sign";
        let encoded = loaded.sign(data, algorithm).expect("signs");
        let signature = Signature::try_from(encoded.as_slice()).expect("wire form decodes");
        assert_eq!(signature.algorithm().as_str(), name);
        key.public_key()
            .key_data()
            .verify(data, &signature)
            .expect("the public key verifies the signature");
    }

    /// Asserts that none of `flags` is accepted for `key`.
    fn refuses(key: &PrivateKey, flags: &[u32]) {
        let loaded = LoadedKey::load(&agent_key(key)).expect("the key loads");
        for flag in flags {
            assert_eq!(loaded.algorithm(*flag), None, "flag {flag} was accepted");
        }
    }

    #[test]
    fn rsa_signs_with_each_allowed_flag() {
        for key in [&keys().rsa_1024, &keys().rsa_2048] {
            signs(key, 0, SignAlgorithm::RsaSha1, "ssh-rsa");
            signs(
                key,
                SSH_AGENT_RSA_SHA2_256,
                SignAlgorithm::RsaSha256,
                "rsa-sha2-256",
            );
            signs(
                key,
                SSH_AGENT_RSA_SHA2_512,
                SignAlgorithm::RsaSha512,
                "rsa-sha2-512",
            );
            // Both SHA-2 flags at once, and any other bit, are refused.
            refuses(
                key,
                &[
                    SSH_AGENT_RSA_SHA2_256 | SSH_AGENT_RSA_SHA2_512,
                    1,
                    8,
                    0xffff_ffff,
                ],
            );
        }
    }

    #[test]
    fn native_keys_sign_without_flags_and_refuse_the_rsa_ones() {
        for (key, name) in [
            (&keys().ed25519, "ssh-ed25519"),
            (&keys().ecdsa_p256, "ecdsa-sha2-nistp256"),
            (&keys().ecdsa_p384, "ecdsa-sha2-nistp384"),
            (&keys().ecdsa_p521, "ecdsa-sha2-nistp521"),
            (&keys().dsa, "ssh-dss"),
        ] {
            signs(key, 0, SignAlgorithm::Native, name);
            refuses(key, &[SSH_AGENT_RSA_SHA2_256, SSH_AGENT_RSA_SHA2_512, 1]);
        }
    }

    #[test]
    fn sign_refuses_an_algorithm_that_does_not_belong_to_the_key() {
        let data = b"data to sign";
        let wrong = [
            SignAlgorithm::Native,
            SignAlgorithm::RsaSha1,
            SignAlgorithm::RsaSha256,
            SignAlgorithm::RsaSha512,
        ];
        let keys = keys();
        for (key, allowed) in [
            (&keys.ed25519, &[SignAlgorithm::Native][..]),
            (&keys.dsa, &[SignAlgorithm::Native][..]),
            (
                &keys.rsa_2048,
                &[
                    SignAlgorithm::RsaSha1,
                    SignAlgorithm::RsaSha256,
                    SignAlgorithm::RsaSha512,
                ][..],
            ),
        ] {
            let loaded = LoadedKey::load(&agent_key(key)).expect("the key loads");
            for algorithm in wrong {
                assert_eq!(
                    loaded.sign(data, algorithm).is_some(),
                    allowed.contains(&algorithm),
                    "{algorithm:?}"
                );
            }
        }
    }

    #[test]
    fn a_dsa_signature_is_the_fixed_forty_byte_form() {
        let loaded = LoadedKey::load(&agent_key(&keys().dsa)).expect("the key loads");
        let signature = loaded
            .sign(b"data to sign", SignAlgorithm::Native)
            .expect("signs");
        // string "ssh-dss" (11 bytes) then string of 40 bytes (RFC 4253 §6.6).
        let mut rest = signature.as_slice();
        let take = |rest: &mut &[u8]| -> Vec<u8> {
            let len = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
            let (head, tail) = rest[4..].split_at(len);
            *rest = tail;
            head.to_vec()
        };
        assert_eq!(take(&mut rest), b"ssh-dss");
        assert_eq!(take(&mut rest).len(), 40);
        assert!(rest.is_empty());
    }

    #[test]
    fn rejects_keys_outside_the_accepted_sizes() {
        // The rsa crate refuses to generate below 1024 bits, so the key below
        // the OpenSSH minimum is made with its unchecked generator.
        let small = rsa::PrivateKey::new_unchecked(&mut rng(), 512).unwrap();
        let small = RsaKeypair::try_from(&small).unwrap();
        let small = PrivateKey::new(KeypairData::from(small), "small").unwrap();
        assert!(
            LoadedKey::load(&agent_key(&small)).is_none(),
            "a 512-bit RSA key must be refused"
        );
        assert!(
            LoadedKey::load(&agent_key(&keys().rsa_1024)).is_some(),
            "1024 bits is OpenSSH's own minimum, so it is accepted"
        );

        // A DSA key whose q is not 160 bits cannot make the fixed 40-byte
        // ssh-dss signature, so it is refused rather than signed badly.
        let KeypairData::Dsa(loaded) = keys().dsa.key_data() else {
            panic!("the fixture is not a DSA key");
        };
        for q in [vec![0x7f; 28], vec![0x7f]] {
            let public = ssh_key::public::DsaPublicKey::new(
                loaded.public().p().clone(),
                ssh_key::Mpint::from_positive_bytes(&q),
                loaded.public().g().clone(),
                loaded.public().y().clone(),
            )
            .unwrap();
            let keypair =
                ssh_key::private::DsaKeypair::new(public, loaded.private().clone()).unwrap();
            let key = PrivateKey::new(KeypairData::from(keypair), "dsa").unwrap();
            assert!(
                LoadedKey::load(&agent_key(&key)).is_none(),
                "a {}-bit q must be refused",
                q.len() * 8
            );
        }
    }

    #[test]
    fn modulus_bit_length() {
        assert_eq!(modulus_bits(&[]), 0);
        assert_eq!(modulus_bits(&[1]), 1);
        assert_eq!(modulus_bits(&[0x80, 0]), 16);
        assert_eq!(modulus_bits(&[0x7f, 0]), 15);
    }

    #[test]
    fn rejects_garbage_and_debug_redacts() {
        let key = AgentKey {
            id: "id".into(),
            name: "name".into(),
            private_key_openssh: String::from("not a key").into(),
        };
        assert!(LoadedKey::load(&key).is_none());
        assert!(!format!("{key:?}").contains("not a key"));
    }
}
