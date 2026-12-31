//! SSH keys for vault items: generating new ones and importing existing ones.
//!
//! The vault stores the private key as an unencrypted OpenSSH PEM, the public
//! key as one `ssh-... AAAA...` line without a comment, and the fingerprint as
//! `SHA256:...` without padding, exactly as `ssh-keygen -l` prints it. This
//! matches what the Bitwarden clients store.
//!
//! Import reads RSA, ECDSA (P-256, P-384, P-521), Ed25519 and DSA keys from
//! OpenSSH files, PEM files (PKCS#8, PKCS#1 "RSA PRIVATE KEY", SEC1 "EC
//! PRIVATE KEY", OpenSSL's "DSA PRIVATE KEY", each encrypted or not) and
//! PuTTY `.ppk` files (versions 2 and 3, encrypted or not).

mod pem;
mod ppk;

use ssh_key::private::{
    DsaKeypair, EcdsaKeypair, EcdsaPrivateKey, Ed25519Keypair, KeypairData, RsaKeypair,
};
use ssh_key::public::{EcdsaPublicKey, Ed25519PublicKey};
use ssh_key::rand_core::UnwrapErr;
use ssh_key::{EcdsaCurve, HashAlg, LineEnding, PrivateKey};
use thiserror::Error;

use crate::vault;

/// The key types the generator offers. Bitwarden offers Ed25519, RSA 3072,
/// RSA 4096 and ECDSA; 2048-bit RSA is added for older servers that insist
/// on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    Ed25519,
    EcdsaP256,
    EcdsaP384,
    EcdsaP521,
    Rsa2048,
    Rsa3072,
    Rsa4096,
}

/// The first line of an OpenSSH private key file.
const OPENSSH_BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----"; // privacy:allow (PEM format marker, not a key)

/// RSA key sizes accepted: OpenSSH's range, which the agent serves.
const MIN_RSA_BITS: u32 = 1024;
const MAX_RSA_BITS: u32 = 16384;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SshKeyError {
    #[error("the key is protected by a passphrase")]
    PassphraseNeeded,
    #[error("the passphrase is wrong")]
    WrongPassphrase,
    #[error("this is a public key; a private key is needed")]
    PublicKey,
    #[error("the key type is not supported (use RSA, ECDSA P-256, P-384 or P-521, Ed25519 or DSA)")]
    Unsupported,
    #[error("security key (sk-) SSH keys are not supported yet")]
    SecurityKey,
    #[error("RSA keys shorter than 1024 bits are not supported")]
    TooShort,
    #[error("RSA keys longer than 16384 bits are not supported")]
    TooLong,
    #[error("only 1024-bit DSA keys can be used with SSH")]
    DsaSize,
    #[error("the key is encrypted in a way Hushjar cannot read")]
    UnsupportedEncryption,
    #[error(
        "this is not a private key in a format Hushjar can read (OpenSSH, PEM, PKCS#8 or PuTTY)"
    )]
    Unreadable,
    #[error("could not generate a key")]
    Generate,
}

/// Generates a new unencrypted key pair.
pub fn generate(algorithm: Algorithm) -> Result<vault::SshKey, SshKeyError> {
    let mut rng = UnwrapErr(getrandom::SysRng);
    let ecdsa = |rng: &mut UnwrapErr<getrandom::SysRng>, curve| {
        EcdsaKeypair::random(rng, curve)
            .map(KeypairData::from)
            .map_err(|_| SshKeyError::Generate)
    };
    let data = match algorithm {
        Algorithm::Ed25519 => KeypairData::from(Ed25519Keypair::random(&mut rng)),
        Algorithm::EcdsaP256 => ecdsa(&mut rng, EcdsaCurve::NistP256)?,
        Algorithm::EcdsaP384 => ecdsa(&mut rng, EcdsaCurve::NistP384)?,
        Algorithm::EcdsaP521 => ecdsa(&mut rng, EcdsaCurve::NistP521)?,
        Algorithm::Rsa2048 => rsa_data(&mut rng, 2048)?,
        Algorithm::Rsa3072 => rsa_data(&mut rng, 3072)?,
        Algorithm::Rsa4096 => rsa_data(&mut rng, 4096)?,
    };
    let key = PrivateKey::new(data, "").map_err(|_| SshKeyError::Generate)?;
    to_vault(&key)
}

fn rsa_data(
    rng: &mut UnwrapErr<getrandom::SysRng>,
    bits: usize,
) -> Result<KeypairData, SshKeyError> {
    RsaKeypair::random(rng, bits)
        .map(KeypairData::from)
        .map_err(|_| SshKeyError::Generate)
}

/// Reads a private key (see the module documentation for the formats) and
/// returns it as an unencrypted OpenSSH key. The passphrase is ignored for
/// keys that are not encrypted.
pub fn import(text: &str, passphrase: Option<&str>) -> Result<vault::SshKey, SshKeyError> {
    let text = text.trim_start_matches('\u{feff}').trim();
    let first = text.lines().next().unwrap_or("").trim();
    let data = if first == OPENSSH_BEGIN {
        openssh(text, passphrase)?
    } else if first.starts_with("PuTTY-User-Key-File-") {
        ppk::read(text, passphrase)?
    } else if first.starts_with("-----BEGIN ") {
        pem::read(text, passphrase)?
    } else if first.starts_with("ssh-")
        || first.starts_with("ecdsa-")
        || first.starts_with("sk-")
        || first.starts_with("---- BEGIN SSH2 PUBLIC KEY")
    {
        return Err(SshKeyError::PublicKey);
    } else {
        return Err(SshKeyError::Unreadable);
    };
    let key = PrivateKey::new(checked(data)?, "").map_err(|_| SshKeyError::Unreadable)?;
    to_vault(&key)
}

/// Recomputes the public key and fingerprint from an unencrypted OpenSSH
/// private key, for when the user pastes or edits the private key.
pub fn from_private(private_openssh: &str) -> Result<vault::SshKey, SshKeyError> {
    import(private_openssh, None)
}

fn openssh(text: &str, passphrase: Option<&str>) -> Result<KeypairData, SshKeyError> {
    let key = PrivateKey::from_openssh(text).map_err(|e| match e {
        ssh_key::Error::AlgorithmUnknown | ssh_key::Error::AlgorithmUnsupported { .. } => {
            SshKeyError::Unsupported
        }
        _ => SshKeyError::Unreadable,
    })?;
    if !key.is_encrypted() {
        return Ok(key.key_data().clone());
    }
    let pass = passphrase.ok_or(SshKeyError::PassphraseNeeded)?;
    let key = key
        .decrypt(pass)
        .map_err(|_| SshKeyError::WrongPassphrase)?;
    Ok(key.key_data().clone())
}

/// Accepts only the key types the agent can sign with, after checking that
/// the private key belongs to the public key stored with it. Every import
/// goes through here, whatever its format.
fn checked(data: KeypairData) -> Result<KeypairData, SshKeyError> {
    match &data {
        KeypairData::Ed25519(k) => {
            if Ed25519PublicKey::from(&k.private) != k.public {
                return Err(SshKeyError::Unreadable);
            }
            Ok(data)
        }
        KeypairData::Ecdsa(k) => {
            let derived = ecdsa_keypair(k.curve(), k.private_key_bytes())?;
            if derived.public_key_bytes() != k.public_key_bytes() {
                return Err(SshKeyError::Unreadable);
            }
            Ok(KeypairData::from(derived))
        }
        KeypairData::Rsa(k) => {
            use rsa::traits::PublicKeyParts;
            // Checks that the primes multiply to the modulus and that the
            // exponents fit; rebuilding also recomputes the CRT coefficient.
            let key = rsa::PrivateKey::try_from(k).map_err(|_| SshKeyError::Unreadable)?;
            if key.n().bit_width_vartime() < MIN_RSA_BITS {
                return Err(SshKeyError::TooShort);
            }
            if key.n().bit_width_vartime() > MAX_RSA_BITS {
                return Err(SshKeyError::TooLong);
            }
            RsaKeypair::try_from(&key)
                .map(KeypairData::from)
                .map_err(|_| SshKeyError::Unreadable)
        }
        KeypairData::Dsa(k) => {
            // RFC 4253's ssh-dss signs with SHA-1 and a 160-bit q; OpenSSH
            // only ever took 1024-bit keys.
            if bits(k.public().p()) != 1024 || bits(k.public().q()) != 160 {
                return Err(SshKeyError::DsaSize);
            }
            dsa_check(k)?;
            Ok(data)
        }
        KeypairData::SkEcdsaSha2NistP256(_) | KeypairData::SkEd25519(_) => {
            Err(SshKeyError::SecurityKey)
        }
        _ => Err(SshKeyError::Unsupported),
    }
}

/// Builds an ECDSA key pair from its private scalar (big-endian, leading
/// zeroes optional), deriving the public point.
fn ecdsa_keypair(curve: EcdsaCurve, scalar: &[u8]) -> Result<EcdsaKeypair, SshKeyError> {
    let bad = |_| SshKeyError::Unreadable;
    Ok(match curve {
        EcdsaCurve::NistP256 => {
            let sk = p256::SecretKey::from_slice(scalar).map_err(bad)?;
            EcdsaKeypair::NistP256 {
                public: sk.public_key().into(),
                private: EcdsaPrivateKey::from(sk),
            }
        }
        EcdsaCurve::NistP384 => {
            let sk = p384::SecretKey::from_slice(scalar).map_err(bad)?;
            EcdsaKeypair::NistP384 {
                public: sk.public_key().into(),
                private: EcdsaPrivateKey::from(sk),
            }
        }
        EcdsaCurve::NistP521 => {
            let sk = p521::SecretKey::from_slice(scalar).map_err(bad)?;
            EcdsaKeypair::NistP521 {
                public: sk.public_key().into(),
                private: EcdsaPrivateKey::from(sk),
            }
        }
    })
}

/// The curve of an ECDSA public key.
fn ecdsa_curve(public: &EcdsaPublicKey) -> EcdsaCurve {
    match public {
        EcdsaPublicKey::NistP256(_) => EcdsaCurve::NistP256,
        EcdsaPublicKey::NistP384(_) => EcdsaCurve::NistP384,
        EcdsaPublicKey::NistP521(_) => EcdsaCurve::NistP521,
    }
}

/// The length of a positive integer in bits.
fn bits(n: &ssh_key::Mpint) -> u32 {
    let bytes = n.as_positive_bytes().unwrap_or_default();
    let bytes = &bytes[bytes.iter().take_while(|&&b| b == 0).count()..];
    match bytes.first() {
        Some(first) => bytes.len() as u32 * 8 - first.leading_zeros(),
        None => 0,
    }
}

/// Checks a DSA key's parameters and that its private key `x` gives its
/// public key `y`: a signature made with `x` has to verify with `y`.
fn dsa_check(key: &DsaKeypair) -> Result<(), SshKeyError> {
    use dsa::signature::{Signer, Verifier};
    let signing = dsa::SigningKey::try_from(key).map_err(|_| SshKeyError::Unreadable)?;
    let message = b"hushjar key check";
    let signature: dsa::Signature = signing
        .try_sign(message)
        .map_err(|_| SshKeyError::Unreadable)?;
    signing
        .verifying_key()
        .verify(message, &signature)
        .map_err(|_| SshKeyError::Unreadable)
}

/// Builds the stored form of a decrypted key. The comment is dropped, as
/// Bitwarden does.
fn to_vault(key: &PrivateKey) -> Result<vault::SshKey, SshKeyError> {
    let mut key = key.clone();
    key.set_comment("");
    let private = key
        .to_openssh(LineEnding::LF)
        .map_err(|_| SshKeyError::Unreadable)?;
    let public = key
        .public_key()
        .to_openssh()
        .map_err(|_| SshKeyError::Unreadable)?;
    Ok(vault::SshKey {
        private_key: private.to_string(),
        public_key: public.trim_end().to_string(),
        fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Algorithm; 7] = [
        Algorithm::Ed25519,
        Algorithm::EcdsaP256,
        Algorithm::EcdsaP384,
        Algorithm::EcdsaP521,
        Algorithm::Rsa2048,
        Algorithm::Rsa3072,
        Algorithm::Rsa4096,
    ];

    #[test]
    fn generated_keys_round_trip() {
        for alg in ALL {
            if matches!(alg, Algorithm::Rsa3072 | Algorithm::Rsa4096) {
                continue; // slow; the 2048-bit key covers RSA
            }
            let k = generate(alg).unwrap();
            assert!(k.private_key.starts_with(OPENSSH_BEGIN));
            assert!(!k.private_key.contains('\r'));
            assert!(k.fingerprint.starts_with("SHA256:") && !k.fingerprint.ends_with('='));
            let prefix = match alg {
                Algorithm::Ed25519 => "ssh-ed25519 ",
                Algorithm::EcdsaP256 => "ecdsa-sha2-nistp256 ",
                Algorithm::EcdsaP384 => "ecdsa-sha2-nistp384 ",
                Algorithm::EcdsaP521 => "ecdsa-sha2-nistp521 ",
                _ => "ssh-rsa ",
            };
            assert!(
                k.public_key.starts_with(prefix),
                "{alg:?}: {}",
                k.public_key
            );
            assert_eq!(k.public_key.split(' ').count(), 2, "no comment");
            let again = from_private(&k.private_key).unwrap();
            assert_eq!(again, k, "{alg:?}");
        }
    }

    #[test]
    fn generated_keys_differ() {
        for alg in [Algorithm::Ed25519, Algorithm::EcdsaP256] {
            let a = generate(alg).unwrap();
            let b = generate(alg).unwrap();
            assert_ne!(a.fingerprint, b.fingerprint);
        }
    }

    #[test]
    fn import_rejects_public_keys_and_garbage() {
        let k = generate(Algorithm::Ed25519).unwrap();
        assert_eq!(import(&k.public_key, None), Err(SshKeyError::PublicKey));
        assert_eq!(import("hello world", None), Err(SshKeyError::Unreadable));
        assert_eq!(import("", None), Err(SshKeyError::Unreadable));
        let broken = format!("{OPENSSH_BEGIN}\nAAAA\n-----END OPENSSH PRIVATE KEY-----");
        assert_eq!(import(&broken, None), Err(SshKeyError::Unreadable));
        for label in ["RSA", "EC", "DSA"] {
            let pem = format!(
                "-----BEGIN {label} PRIVATE KEY-----\nAAAA\n-----END {label} PRIVATE KEY-----"
            );
            assert_eq!(import(&pem, None), Err(SshKeyError::Unreadable), "{label}");
        }
        let public = "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----";
        assert_eq!(import(public, None), Err(SshKeyError::PublicKey));
        let truncated = "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\n";
        assert_eq!(import(truncated, None), Err(SshKeyError::Unreadable));
    }

    #[test]
    fn import_tolerates_surrounding_whitespace_and_crlf() {
        let k = generate(Algorithm::Ed25519).unwrap();
        let text = format!("\n  {}\n\n", k.private_key.replace('\n', "\r\n"));
        assert_eq!(import(&text, None).unwrap().fingerprint, k.fingerprint);
    }
}
