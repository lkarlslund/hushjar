//! The password-based encryption schemes of encrypted PKCS#8 files from
//! before PBES2: PKCS#12's SHA-1 with triple DES (what OpenSSL before 1.1
//! wrote by default) and PKCS#5 v1.5's PBES1 with single DES.

use aes::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::Pkcs7};
use pkcs8::der::asn1::{OctetStringRef, UintRef};
use pkcs8::der::{Decode, Encode, Reader, SliceReader};
use pkcs8::spki::AlgorithmIdentifierRef;
use sha1::{Digest, Sha1};
use zeroize::Zeroizing;

use crate::sshkey::SshKeyError;

const PBES2: &str = "1.2.840.113549.1.5.13";
const PKCS12_SHA1_3DES: &str = "1.2.840.113549.1.12.1.3";
const PKCS12_SHA1_2DES: &str = "1.2.840.113549.1.12.1.4";
const PBES1_MD5_DES: &str = "1.2.840.113549.1.5.3";
const PBES1_SHA1_DES: &str = "1.2.840.113549.1.5.10";

/// More iterations than any real file uses; refuses files that would hang.
const MAX_ITERATIONS: u32 = 1 << 24;

/// The parts of an `EncryptedPrivateKeyInfo`: the scheme's OID, its
/// parameters as DER, and the encrypted key.
pub(super) struct Wrapper<'a> {
    pub oid: String,
    params: Option<Vec<u8>>,
    data: &'a [u8],
}

impl Wrapper<'_> {
    pub fn is_pbes2(&self) -> bool {
        self.oid == PBES2
    }
}

pub(super) fn wrapper(der: &[u8]) -> Option<Wrapper<'_>> {
    let mut r = SliceReader::new(der).ok()?;
    let (alg, data): (AlgorithmIdentifierRef<'_>, &OctetStringRef) = r
        .sequence(|r| {
            Ok::<_, pkcs8::der::Error>((AlgorithmIdentifierRef::decode(r)?, Decode::decode(r)?))
        })
        .ok()?;
    if !r.is_finished() {
        return None;
    }
    Some(Wrapper {
        oid: alg.oid.to_string(),
        params: match alg.parameters {
            Some(p) => Some(p.to_der().ok()?),
            None => None,
        },
        data: data.as_bytes(),
    })
}

/// Decrypts a PBES1 or PKCS#12 encrypted key.
pub(super) fn decrypt(w: &Wrapper<'_>, pass: &str) -> Result<Zeroizing<Vec<u8>>, SshKeyError> {
    let scheme = match w.oid.as_str() {
        PKCS12_SHA1_3DES | PKCS12_SHA1_2DES | PBES1_MD5_DES | PBES1_SHA1_DES => w.oid.as_str(),
        _ => return Err(SshKeyError::UnsupportedEncryption),
    };
    let (salt, iterations) = params(w.params.as_deref()).ok_or(SshKeyError::Unreadable)?;
    let wrong = || SshKeyError::WrongPassphrase;
    let plain = match scheme {
        PKCS12_SHA1_3DES | PKCS12_SHA1_2DES => {
            let key_len = if scheme == PKCS12_SHA1_3DES { 24 } else { 16 };
            let password = bmp_string(pass);
            let key = pkcs12_kdf(&password, &salt, iterations, 1, key_len);
            let iv = pkcs12_kdf(&password, &salt, iterations, 2, 8);
            if scheme == PKCS12_SHA1_3DES {
                cbc::Decryptor::<des::TdesEde3>::new_from_slices(&key, &iv)
                    .map_err(|_| wrong())?
                    .decrypt_padded_vec::<Pkcs7>(w.data)
            } else {
                cbc::Decryptor::<des::TdesEde2>::new_from_slices(&key, &iv)
                    .map_err(|_| wrong())?
                    .decrypt_padded_vec::<Pkcs7>(w.data)
            }
        }
        _ => {
            if salt.len() != 8 {
                return Err(SshKeyError::Unreadable);
            }
            let dk = if scheme == PBES1_MD5_DES {
                pbkdf1::<md5::Md5>(pass.as_bytes(), &salt, iterations)
            } else {
                pbkdf1::<Sha1>(pass.as_bytes(), &salt, iterations)
            };
            cbc::Decryptor::<des::Des>::new_from_slices(&dk[..8], &dk[8..16])
                .map_err(|_| wrong())?
                .decrypt_padded_vec::<Pkcs7>(w.data)
        }
    };
    plain.map(Zeroizing::new).map_err(|_| wrong())
}

/// `SEQUENCE { salt OCTET STRING, iterations INTEGER }`, the parameters of
/// both schemes.
fn params(der: Option<&[u8]>) -> Option<(Vec<u8>, u32)> {
    let mut r = SliceReader::new(der?).ok()?;
    let (salt, count): (&OctetStringRef, UintRef<'_>) = r
        .sequence(|r| Ok::<_, pkcs8::der::Error>((Decode::decode(r)?, UintRef::decode(r)?)))
        .ok()?;
    let bytes = count.as_bytes();
    if bytes.len() > 4 {
        return None;
    }
    let count = bytes.iter().fold(0u32, |n, &b| (n << 8) | u32::from(b));
    (1..=MAX_ITERATIONS)
        .contains(&count)
        .then(|| (salt.as_bytes().to_vec(), count))
}

/// The passphrase as PKCS#12 wants it: UTF-16 big-endian with a two-byte
/// terminator.
fn bmp_string(pass: &str) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(pass.len() * 2 + 2));
    for unit in pass.encode_utf16() {
        out.extend_from_slice(&unit.to_be_bytes());
    }
    out.extend_from_slice(&[0, 0]);
    out
}

/// The PKCS#12 key derivation (RFC 7292, appendix B.2) with SHA-1. `id` is
/// 1 for the key and 2 for the IV.
fn pkcs12_kdf(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    id: u8,
    len: usize,
) -> Zeroizing<Vec<u8>> {
    const U: usize = 20;
    const V: usize = 64;
    let fill = |s: &[u8]| -> Vec<u8> {
        if s.is_empty() {
            return Vec::new();
        }
        let n = V * s.len().div_ceil(V);
        s.iter().copied().cycle().take(n).collect()
    };
    let mut i = Zeroizing::new(fill(salt));
    i.extend_from_slice(&fill(password));
    let mut out = Zeroizing::new(Vec::with_capacity(len + U));
    loop {
        let mut h = Sha1::new();
        h.update([id; V]);
        h.update(&i[..]);
        let mut a = h.finalize();
        for _ in 1..iterations {
            a = Sha1::digest(a);
        }
        out.extend_from_slice(&a);
        if out.len() >= len {
            break;
        }
        // I_j = (I_j + B + 1) mod 2^(8V), with B = A repeated to V bytes.
        let b: Vec<u8> = a.iter().copied().cycle().take(V).collect();
        for block in i.chunks_mut(V) {
            let mut carry = 1u16;
            for k in (0..V).rev() {
                let sum = u16::from(block[k]) + u16::from(b[k]) + carry;
                block[k] = sum as u8;
                carry = sum >> 8;
            }
        }
    }
    out.truncate(len);
    out
}

/// PBKDF1 (RFC 8018, section 5.1) giving 16 bytes: the DES key and IV.
fn pbkdf1<D: Digest>(pass: &[u8], salt: &[u8], iterations: u32) -> Zeroizing<Vec<u8>> {
    let mut t = D::new().chain_update(pass).chain_update(salt).finalize();
    for _ in 1..iterations {
        t = D::digest(&t);
    }
    Zeroizing::new(t[..16].to_vec())
}
