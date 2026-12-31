//! PEM private keys: PKCS#8 (plain and encrypted), and the older OpenSSL
//! forms PKCS#1 (RSA), SEC1 (EC) and DSA, plain or with OpenSSL's legacy
//! `Proc-Type: 4,ENCRYPTED` encryption.

use aes::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::Pkcs7};
use base64::Engine;
use pkcs8::der::Decode;
use pkcs8::der::asn1::UintRef;
use pkcs8::{DecodePrivateKey, EncryptedPrivateKeyInfoRef, ObjectIdentifier, PrivateKeyInfoRef};
use sha1::Digest;
use ssh_key::EcdsaCurve;
use ssh_key::Mpint;
use ssh_key::private::{DsaKeypair, DsaPrivateKey, Ed25519Keypair, KeypairData, RsaKeypair};
use ssh_key::public::DsaPublicKey;
use zeroize::Zeroizing;

use super::{SshKeyError, ecdsa_keypair};

/// OIDs of the key algorithms in PKCS#8 files.
const ED25519: &str = "1.3.101.112";
const RSA: &str = "1.2.840.113549.1.1.1";
const EC: &str = "1.2.840.10045.2.1";
const DSA: &str = "1.2.840.10040.4.1";

/// OIDs of the named curves.
const P256: &str = "1.2.840.10045.3.1.7";
const P384: &str = "1.3.132.0.34";
const P521: &str = "1.3.132.0.35";

/// One PEM block: its label, its RFC 1421 headers and its decoded body.
struct Block {
    label: String,
    headers: Vec<(String, String)>,
    der: Zeroizing<Vec<u8>>,
}

impl Block {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Reads a PEM file whose first line is a `-----BEGIN ...-----` marker.
pub(super) fn read(text: &str, passphrase: Option<&str>) -> Result<KeypairData, SshKeyError> {
    let mut lines = text.lines().map(str::trim);
    loop {
        let block = next_block(&mut lines)?;
        return match block.label.as_str() {
            // `openssl ecparam -genkey` writes the curve before the key.
            "EC PARAMETERS" | "DSA PARAMETERS" => continue,
            "PRIVATE KEY" => from_pkcs8(&block.der),
            "ENCRYPTED PRIVATE KEY" => pkcs8_encrypted(&block.der, passphrase),
            "RSA PRIVATE KEY" | "EC PRIVATE KEY" | "DSA PRIVATE KEY" => {
                traditional(&block, passphrase)
            }
            "PUBLIC KEY" | "RSA PUBLIC KEY" | "DSA PUBLIC KEY" | "SSH2 PUBLIC KEY"
            | "CERTIFICATE" => Err(SshKeyError::PublicKey),
            _ => Err(SshKeyError::Unreadable),
        };
    }
}

/// The next PEM block in `lines`, skipping anything before its marker.
fn next_block<'a>(lines: &mut impl Iterator<Item = &'a str>) -> Result<Block, SshKeyError> {
    let label = lines
        .find_map(|l| l.strip_prefix("-----BEGIN ")?.strip_suffix("-----"))
        .ok_or(SshKeyError::Unreadable)?
        .to_string();
    let end = format!("-----END {label}-----");
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut body = Zeroizing::new(String::new());
    let mut in_headers = true;
    for line in lines.by_ref() {
        if line == end {
            let der = base64::engine::general_purpose::STANDARD
                .decode(body.as_bytes())
                .map_err(|_| SshKeyError::Unreadable)?;
            return Ok(Block {
                label,
                headers,
                der: Zeroizing::new(der),
            });
        }
        if in_headers {
            if let Some((name, value)) = line.split_once(':') {
                headers.push((name.trim().to_string(), value.trim().to_string()));
                continue;
            }
            in_headers = false;
            if line.is_empty() {
                continue;
            }
        }
        body.push_str(line);
    }
    Err(SshKeyError::Unreadable)
}

// ------------------------------------------------------------------ PKCS#8

fn pkcs8_encrypted(der: &[u8], passphrase: Option<&str>) -> Result<KeypairData, SshKeyError> {
    let wrapper = pbes1::wrapper(der).ok_or(SshKeyError::Unreadable)?;
    let pbes2 = if wrapper.is_pbes2() {
        // Its parameters name a key derivation and a cipher it may not know.
        Some(
            EncryptedPrivateKeyInfoRef::try_from(der)
                .map_err(|_| SshKeyError::UnsupportedEncryption)?,
        )
    } else {
        None
    };
    let pass = passphrase.ok_or(SshKeyError::PassphraseNeeded)?;
    // The wrapper has been read, so a failure from here on is the passphrase.
    // It usually fails the padding check, but about one time in 256 the
    // garbage ends in valid padding and fails as DER instead (or, rarer
    // still, is DER but no key).
    let plain = match pbes2 {
        Some(info) => match info.decrypt(pass) {
            Ok(plain) => Zeroizing::new(plain.as_bytes().to_vec()),
            Err(pkcs8::Error::EncryptedPrivateKey(pkcs8::pkcs5::Error::UnsupportedAlgorithm {
                ..
            })) => return Err(SshKeyError::UnsupportedEncryption),
            Err(_) => return Err(SshKeyError::WrongPassphrase),
        },
        None => pbes1::decrypt(&wrapper, pass)?,
    };
    PrivateKeyInfoRef::try_from(plain.as_slice()).map_err(|_| SshKeyError::WrongPassphrase)?;
    from_pkcs8(&plain).map_err(after_decrypt)
}

fn from_pkcs8(der: &[u8]) -> Result<KeypairData, SshKeyError> {
    let info = PrivateKeyInfoRef::try_from(der).map_err(|_| SshKeyError::Unreadable)?;
    Ok(match info.algorithm.oid.to_string().as_str() {
        ED25519 => {
            let signing = ed25519_dalek::SigningKey::from_pkcs8_der(der)
                .map_err(|_| SshKeyError::Unreadable)?;
            KeypairData::from(Ed25519Keypair::from(signing))
        }
        RSA => {
            let rsa = rsa::PrivateKey::from_pkcs8_der(der).map_err(|_| SshKeyError::Unreadable)?;
            KeypairData::from(RsaKeypair::try_from(rsa).map_err(|_| SshKeyError::Unreadable)?)
        }
        EC => {
            let curve = info
                .algorithm
                .parameters_oid()
                .map_err(|_| SshKeyError::Unreadable)?;
            sec1(info.private_key.as_bytes(), Some(curve))?
        }
        DSA => {
            let signing =
                dsa::SigningKey::from_pkcs8_der(der).map_err(|_| SshKeyError::Unreadable)?;
            KeypairData::from(DsaKeypair::from(&signing))
        }
        _ => return Err(SshKeyError::Unsupported),
    })
}

// ------------------------------------------- PKCS#1, SEC1 and OpenSSL's DSA

fn traditional(block: &Block, passphrase: Option<&str>) -> Result<KeypairData, SshKeyError> {
    let decode = |der: &[u8]| match block.label.as_str() {
        "RSA PRIVATE KEY" => pkcs1(der),
        "EC PRIVATE KEY" => sec1(der, None),
        _ => openssl_dsa(der),
    };
    let Some(proc_type) = block.header("Proc-Type") else {
        return decode(&block.der);
    };
    if proc_type.replace(' ', "") != "4,ENCRYPTED" {
        return Err(SshKeyError::Unreadable);
    }
    let (name, iv) = block
        .header("DEK-Info")
        .and_then(|v| v.split_once(','))
        .ok_or(SshKeyError::Unreadable)?;
    let cipher = LegacyCipher::named(name.trim()).ok_or(SshKeyError::UnsupportedEncryption)?;
    let iv = hex(iv.trim()).ok_or(SshKeyError::Unreadable)?;
    if iv.len() != cipher.iv_len() {
        return Err(SshKeyError::Unreadable);
    }
    let pass = passphrase.ok_or(SshKeyError::PassphraseNeeded)?;
    let key = evp_bytes_to_key(pass.as_bytes(), &iv[..8], cipher.key_len());
    let plain = cipher
        .decrypt(&key, &iv, &block.der)
        .ok_or(SshKeyError::WrongPassphrase)?;
    decode(&plain).map_err(after_decrypt)
}

/// After a successful decryption, a key that cannot be read means the
/// passphrase was wrong: about one wrong passphrase in 256 still yields
/// valid padding.
fn after_decrypt(e: SshKeyError) -> SshKeyError {
    match e {
        SshKeyError::Unreadable => SshKeyError::WrongPassphrase,
        e => e,
    }
}

fn pkcs1(der: &[u8]) -> Result<KeypairData, SshKeyError> {
    use rsa::pkcs1::DecodeRsaPrivateKey;
    let rsa = rsa::PrivateKey::from_pkcs1_der(der).map_err(|e| match e {
        // More than two primes.
        rsa::pkcs1::Error::Version => SshKeyError::Unsupported,
        _ => SshKeyError::Unreadable,
    })?;
    RsaKeypair::try_from(rsa)
        .map(KeypairData::from)
        .map_err(|_| SshKeyError::Unreadable)
}

/// An SEC1 `ECPrivateKey`. The curve comes from PKCS#8's algorithm
/// parameters, else from the key's own, else from the key's length.
fn sec1(der: &[u8], curve: Option<ObjectIdentifier>) -> Result<KeypairData, SshKeyError> {
    let key = sec1::EcPrivateKey::try_from(der).map_err(|_| SshKeyError::Unreadable)?;
    let oid = curve.or_else(|| key.parameters.and_then(|p| p.named_curve()));
    let curve = match oid.map(|o| o.to_string()).as_deref() {
        Some(P256) => EcdsaCurve::NistP256,
        Some(P384) => EcdsaCurve::NistP384,
        Some(P521) => EcdsaCurve::NistP521,
        Some(_) => return Err(SshKeyError::Unsupported),
        None => match key.private_key.len() {
            32 => EcdsaCurve::NistP256,
            48 => EcdsaCurve::NistP384,
            66 => EcdsaCurve::NistP521,
            _ => return Err(SshKeyError::Unreadable),
        },
    };
    Ok(KeypairData::from(ecdsa_keypair(curve, key.private_key)?))
}

/// OpenSSL's DSA private key: `SEQUENCE { 0, p, q, g, y, x }`.
fn openssl_dsa(der: &[u8]) -> Result<KeypairData, SshKeyError> {
    let bad = |_: pkcs8::der::Error| SshKeyError::Unreadable;
    let bad_key = |_: ssh_key::Error| SshKeyError::Unreadable;
    let mut reader = pkcs8::der::SliceReader::new(der).map_err(bad)?;
    let ints = pkcs8::der::Reader::sequence(&mut reader, |r| {
        let mut ints = Vec::with_capacity(6);
        for _ in 0..6 {
            ints.push(UintRef::decode(r)?);
        }
        Ok::<_, pkcs8::der::Error>(ints)
    })
    .map_err(bad)?;
    if !ints[0].as_bytes().iter().all(|&b| b == 0) {
        return Err(SshKeyError::Unreadable);
    }
    let m = |i: usize| Mpint::from_positive_bytes(ints[i].as_bytes());
    let public = DsaPublicKey::new(m(1), m(2), m(3), m(4)).map_err(bad_key)?;
    let private = DsaPrivateKey::new(m(5)).map_err(bad_key)?;
    Ok(KeypairData::from(
        DsaKeypair::new(public, private).map_err(bad_key)?,
    ))
}

// ------------------------------------------------ OpenSSL's legacy ciphers

#[derive(Clone, Copy)]
enum LegacyCipher {
    Aes128,
    Aes192,
    Aes256,
    TripleDes,
    Des,
}

impl LegacyCipher {
    fn named(name: &str) -> Option<Self> {
        Some(match name.to_ascii_uppercase().as_str() {
            "AES-128-CBC" => Self::Aes128,
            "AES-192-CBC" => Self::Aes192,
            "AES-256-CBC" => Self::Aes256,
            "DES-EDE3-CBC" => Self::TripleDes,
            "DES-CBC" => Self::Des,
            _ => return None,
        })
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128 => 16,
            Self::Aes192 | Self::TripleDes => 24,
            Self::Aes256 => 32,
            Self::Des => 8,
        }
    }

    fn iv_len(self) -> usize {
        match self {
            Self::Aes128 | Self::Aes192 | Self::Aes256 => 16,
            Self::TripleDes | Self::Des => 8,
        }
    }

    /// CBC with PKCS#7 padding; `None` when the padding is wrong.
    fn decrypt(self, key: &[u8], iv: &[u8], data: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        macro_rules! cbc {
            ($c:ty) => {
                cbc::Decryptor::<$c>::new_from_slices(key, iv)
                    .ok()?
                    .decrypt_padded_vec::<Pkcs7>(data)
                    .ok()
            };
        }
        let plain = match self {
            Self::Aes128 => cbc!(aes::Aes128),
            Self::Aes192 => cbc!(aes::Aes192),
            Self::Aes256 => cbc!(aes::Aes256),
            Self::TripleDes => cbc!(des::TdesEde3),
            Self::Des => cbc!(des::Des),
        };
        plain.map(Zeroizing::new)
    }
}

/// OpenSSL's `EVP_BytesToKey` with MD5 and one round, as its legacy PEM
/// encryption uses: `D_i = MD5(D_{i-1} || passphrase || salt)`.
fn evp_bytes_to_key(pass: &[u8], salt: &[u8], len: usize) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(len + 16));
    let mut prev: Option<Zeroizing<[u8; 16]>> = None;
    while out.len() < len {
        let mut h = md5::Md5::new();
        if let Some(p) = &prev {
            h.update(&p[..]);
        }
        h.update(pass);
        h.update(salt);
        let d = Zeroizing::new(<[u8; 16]>::from(h.finalize()));
        out.extend_from_slice(&d[..]);
        prev = Some(d);
    }
    out.truncate(len);
    out
}

/// Decodes hexadecimal, either case.
pub(super) fn hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

mod pbes1;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evp_bytes_to_key_matches_openssl() {
        // `openssl enc -aes-256-cbc -P -md md5 -S 0102030405060708 -pass pass:secret`
        let key = evp_bytes_to_key(b"secret", &[1, 2, 3, 4, 5, 6, 7, 8], 48);
        let expected = "C9E5A1BD216DBE1317E230CEF48F38EE7F0E17AD64022144BCCEC4A1AA2879AB\
                        E24B32BBBC4EF02ECBCB6576523AD893";
        assert_eq!(hex(expected).unwrap(), key.to_vec());
    }
}
