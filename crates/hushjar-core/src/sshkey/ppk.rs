//! PuTTY private key files (`.ppk`), versions 2 and 3, as described in
//! <https://the.earth.li/~sgtatham/putty/latest/htmldoc/AppendixC.html>.

use aes::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::NoPadding};
use base64::Engine;
use hmac::{KeyInit, Mac};
use sha1::{Digest, Sha1};
use sha2::Sha256;
use ssh_key::Mpint;
use ssh_key::encoding::Decode;
use ssh_key::private::{
    DsaKeypair, DsaPrivateKey, EcdsaKeypair, Ed25519Keypair, Ed25519PrivateKey, KeypairData,
    RsaKeypair, RsaPrivateKey,
};
use ssh_key::public::{EcdsaPublicKey, KeyData};
use zeroize::Zeroizing;

use super::{SshKeyError, ecdsa_curve, ecdsa_keypair, pem::hex};

/// Argon2 settings past these are refused rather than tried: PuTTYgen
/// writes 8 MiB and a fraction of a second's passes.
const MAX_ARGON2_KIB: u32 = 1 << 20;
const MAX_ARGON2_PASSES: u32 = 1 << 12;
const MAX_ARGON2_LANES: u32 = 64;

struct File {
    version: u8,
    algorithm: String,
    encryption: String,
    comment: String,
    public: Vec<u8>,
    private: Zeroizing<Vec<u8>>,
    fields: Vec<(String, String)>,
    mac: Vec<u8>,
}

impl File {
    fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

pub(super) fn read(text: &str, passphrase: Option<&str>) -> Result<KeypairData, SshKeyError> {
    let file = parse(text).ok_or(SshKeyError::Unreadable)?;
    match file.algorithm.as_str() {
        "ssh-rsa"
        | "ssh-dss"
        | "ssh-ed25519"
        | "ecdsa-sha2-nistp256"
        | "ecdsa-sha2-nistp384"
        | "ecdsa-sha2-nistp521" => {}
        a if a.starts_with("sk-") => return Err(SshKeyError::SecurityKey),
        _ => return Err(SshKeyError::Unsupported),
    }
    let encrypted = match file.encryption.as_str() {
        "none" => false,
        "aes256-cbc" => true,
        _ => return Err(SshKeyError::UnsupportedEncryption),
    };
    let (private, mac_key) = if encrypted {
        let argon2 = if file.version == 3 {
            Some(argon2_params(&file)?)
        } else {
            None
        };
        let pass = passphrase.ok_or(SshKeyError::PassphraseNeeded)?;
        if !file.private.len().is_multiple_of(16) {
            return Err(SshKeyError::Unreadable);
        }
        let (key, iv, mac_key) = match argon2 {
            Some((argon2, salt)) => {
                let mut out = Zeroizing::new([0u8; 80]);
                argon2
                    .hash_password_into(pass.as_bytes(), &salt, &mut out[..])
                    .map_err(|_| SshKeyError::Unreadable)?;
                (
                    Zeroizing::new(out[..32].to_vec()),
                    out[32..48].to_vec(),
                    Zeroizing::new(out[48..].to_vec()),
                )
            }
            None => v2_keys(pass.as_bytes()),
        };
        let plain = cbc::Decryptor::<aes::Aes256>::new_from_slices(&key, &iv)
            .map_err(|_| SshKeyError::Unreadable)?
            .decrypt_padded_vec::<NoPadding>(&file.private)
            .map_err(|_| SshKeyError::Unreadable)?;
        (Zeroizing::new(plain), mac_key)
    } else if file.version == 3 {
        (file.private.clone(), Zeroizing::new(Vec::new()))
    } else {
        (file.private.clone(), v2_keys(b"").2)
    };

    // The MAC covers the header fields, the public key and the decrypted
    // private key, so it is also the passphrase check.
    let mut input = Vec::new();
    for part in [
        file.algorithm.as_bytes(),
        file.encryption.as_bytes(),
        file.comment.as_bytes(),
        &file.public,
        &private,
    ] {
        input.extend_from_slice(&(part.len() as u32).to_be_bytes());
        input.extend_from_slice(part);
    }
    let mac_ok = if file.version == 3 {
        let mut m = <hmac::Hmac<Sha256> as KeyInit>::new_from_slice(&mac_key)
            .map_err(|_| SshKeyError::Unreadable)?;
        m.update(&input);
        m.verify_slice(&file.mac).is_ok()
    } else {
        let mut m = <hmac::Hmac<Sha1> as KeyInit>::new_from_slice(&mac_key)
            .map_err(|_| SshKeyError::Unreadable)?;
        m.update(&input);
        m.verify_slice(&file.mac).is_ok()
    };
    input.fill(0);
    if !mac_ok {
        return Err(if encrypted {
            SshKeyError::WrongPassphrase
        } else {
            SshKeyError::Unreadable
        });
    }
    keypair(&file.algorithm, &file.public, &private).ok_or(SshKeyError::Unreadable)
}

/// Splits the file into its fields. Lines may end in LF, CR LF or CR.
fn parse(text: &str) -> Option<File> {
    let mut lines = text.split(['\r', '\n']).filter(|l| !l.is_empty());
    let (version, algorithm) = lines
        .next()?
        .strip_prefix("PuTTY-User-Key-File-")?
        .split_once(": ")?;
    let version = match version {
        "2" => 2,
        "3" => 3,
        _ => return None,
    };
    let mut fields = Vec::new();
    let mut public = None;
    let mut private = None;
    while let Some(line) = lines.next() {
        let (name, value) = line.split_once(": ")?;
        if let Some(kind) = name.strip_suffix("-Lines") {
            let count: usize = value.trim().parse().ok()?;
            let mut b64 = Zeroizing::new(String::new());
            for _ in 0..count {
                b64.push_str(lines.next()?.trim());
            }
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(b64.as_bytes())
                .ok()?;
            match kind {
                "Public" => public = Some(bytes),
                "Private" => private = Some(Zeroizing::new(bytes)),
                _ => return None,
            }
        } else {
            fields.push((name.to_string(), value.to_string()));
        }
    }
    let mut file = File {
        version,
        algorithm: algorithm.trim().to_string(),
        encryption: String::new(),
        comment: String::new(),
        public: public?,
        private: private?,
        fields,
        mac: Vec::new(),
    };
    file.encryption = file.field("Encryption")?.to_string();
    // The comment may be empty, and its trailing spaces count for the MAC.
    file.comment = file.field("Comment").unwrap_or("").to_string();
    file.mac = hex(file.field("Private-MAC")?.trim())?;
    Some(file)
}

/// The Argon2 settings and salt of a version 3 encrypted file.
fn argon2_params(file: &File) -> Result<(argon2::Argon2<'static>, Vec<u8>), SshKeyError> {
    let flavour = match file
        .field("Key-Derivation")
        .ok_or(SshKeyError::Unreadable)?
    {
        "Argon2id" => argon2::Algorithm::Argon2id,
        "Argon2i" => argon2::Algorithm::Argon2i,
        "Argon2d" => argon2::Algorithm::Argon2d,
        _ => return Err(SshKeyError::UnsupportedEncryption),
    };
    let number = |name: &str, max: u32| -> Result<u32, SshKeyError> {
        let n: u32 = file
            .field(name)
            .and_then(|v| v.trim().parse().ok())
            .ok_or(SshKeyError::Unreadable)?;
        if n == 0 || n > max {
            return Err(SshKeyError::UnsupportedEncryption);
        }
        Ok(n)
    };
    let memory = number("Argon2-Memory", MAX_ARGON2_KIB)?;
    let passes = number("Argon2-Passes", MAX_ARGON2_PASSES)?;
    let lanes = number("Argon2-Parallelism", MAX_ARGON2_LANES)?;
    let salt = file
        .field("Argon2-Salt")
        .and_then(|s| hex(s.trim()))
        .ok_or(SshKeyError::Unreadable)?;
    let params = argon2::Params::new(memory, passes, lanes, Some(80))
        .map_err(|_| SshKeyError::UnsupportedEncryption)?;
    Ok((
        argon2::Argon2::new(flavour, argon2::Version::V0x13, params),
        salt,
    ))
}

/// Version 2's cipher key, IV and MAC key, from SHA-1 of the passphrase.
fn v2_keys(pass: &[u8]) -> (Zeroizing<Vec<u8>>, Vec<u8>, Zeroizing<Vec<u8>>) {
    let mut key = Zeroizing::new(Vec::with_capacity(40));
    for n in [0u32, 1] {
        key.extend_from_slice(
            &Sha1::new()
                .chain_update(n.to_be_bytes())
                .chain_update(pass)
                .finalize(),
        );
    }
    key.truncate(32);
    let mac = Sha1::new()
        .chain_update(b"putty-private-key-file-mac-key")
        .chain_update(pass)
        .finalize();
    (key, vec![0; 16], Zeroizing::new(mac.to_vec()))
}

/// Joins the public key with the decrypted private blob. The blob may end
/// in random padding, which is ignored.
fn keypair(algorithm: &str, public: &[u8], private: &[u8]) -> Option<KeypairData> {
    let key_data = KeyData::decode(&mut &public[..]).ok()?;
    if key_data.algorithm().as_str() != algorithm {
        return None;
    }
    let mut r = private;
    Some(match key_data {
        KeyData::Rsa(public) => {
            let d = Mpint::decode(&mut r).ok()?;
            let p = Mpint::decode(&mut r).ok()?;
            let q = Mpint::decode(&mut r).ok()?;
            let iqmp = Mpint::decode(&mut r).ok()?;
            let private = RsaPrivateKey::new(d, iqmp, p, q).ok()?;
            KeypairData::from(RsaKeypair::new(public, private).ok()?)
        }
        KeyData::Dsa(public) => {
            let x = DsaPrivateKey::new(Mpint::decode(&mut r).ok()?).ok()?;
            KeypairData::from(DsaKeypair::new(public, x).ok()?)
        }
        KeyData::Ecdsa(public) => {
            let scalar = Mpint::decode(&mut r).ok()?;
            let derived = ecdsa_keypair(ecdsa_curve(&public), scalar.as_positive_bytes()?).ok()?;
            // Keep the file's public key: the import checks they agree.
            let file_public = match (&public, derived) {
                (EcdsaPublicKey::NistP256(p), EcdsaKeypair::NistP256 { private, .. }) => {
                    EcdsaKeypair::NistP256 {
                        public: *p,
                        private,
                    }
                }
                (EcdsaPublicKey::NistP384(p), EcdsaKeypair::NistP384 { private, .. }) => {
                    EcdsaKeypair::NistP384 {
                        public: *p,
                        private,
                    }
                }
                (EcdsaPublicKey::NistP521(p), EcdsaKeypair::NistP521 { private, .. }) => {
                    EcdsaKeypair::NistP521 {
                        public: *p,
                        private,
                    }
                }
                _ => return None,
            };
            KeypairData::from(file_public)
        }
        KeyData::Ed25519(public) => {
            // PuTTY writes the 32-byte seed as an mpint-style string: a
            // leading zero may be added or dropped.
            let bytes = Zeroizing::new(Vec::<u8>::decode(&mut r).ok()?);
            let bytes = match bytes.as_slice() {
                [0, rest @ ..] if rest.len() == 32 => rest,
                b if b.len() <= 32 => b,
                _ => return None,
            };
            let mut seed = Zeroizing::new([0u8; 32]);
            seed[32 - bytes.len()..].copy_from_slice(bytes);
            KeypairData::from(Ed25519Keypair {
                public,
                private: Ed25519PrivateKey::from_bytes(&seed),
            })
        }
        _ => return None,
    })
}
