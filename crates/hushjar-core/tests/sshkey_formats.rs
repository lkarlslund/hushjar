//! Imports every SSH key fixture in `tests/data/sshkey` (see its README for
//! how each was made) and checks the result against the public key and
//! fingerprint that ssh-keygen (or, for DSA and PuTTY, the source key)
//! gives for it.

use hushjar_core::sshkey::{self, SshKeyError};
use std::path::PathBuf;

const PASS: &str = "fixture pass";
/// The passphrase of the encrypted files copied from the ssh-key crate.
const UPSTREAM_PASS: &str = "123";

fn path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/sshkey")
        .join(name)
}

/// A fixture as the tools wrote it: without the marker the commit hook
/// wants on the PEM "BEGIN" lines.
fn fixture(name: &str) -> String {
    let text = std::fs::read_to_string(path(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
    text.lines()
        .map(|l| l.split(" privacy:allow").next().unwrap())
        .collect::<Vec<_>>()
        .join("\n")
}

/// The expected public key line (without comment) and fingerprint.
fn expected(name: &str) -> (String, String) {
    let public = fixture(&format!("{name}.pub"));
    let public = public.split_whitespace().take(2).collect::<Vec<_>>();
    let fp = fixture(&format!("{name}.fp"));
    (public.join(" "), fp.trim().to_string())
}

/// (file, passphrase, expected key)
const ACCEPTED: &[(&str, Option<&str>, &str)] = &[
    // RSA: PKCS#1 plain and with every legacy PEM cipher, PKCS#8, PuTTY.
    ("rsa-2048.pkcs1.pem", None, "rsa-2048"),
    ("rsa-2048.pkcs1-aes128.pem", Some(PASS), "rsa-2048"),
    ("rsa-2048.pkcs1-aes192.pem", Some(PASS), "rsa-2048"),
    ("rsa-2048.pkcs1-aes256.pem", Some(PASS), "rsa-2048"),
    ("rsa-2048.pkcs1-des3.pem", Some(PASS), "rsa-2048"),
    ("rsa-2048.pkcs1-des.pem", Some(PASS), "rsa-2048"),
    ("rsa-2048.pkcs8.pem", None, "rsa-2048"),
    ("rsa-2048.pkcs8-pbes2-des3.pem", Some(PASS), "rsa-2048"),
    ("rsa-2048.pkcs8-pkcs12-3des.pem", Some(PASS), "rsa-2048"),
    ("rsa-2048.v3-argon2id.ppk", Some(PASS), "rsa-2048"),
    ("rsa-1024.pkcs1.pem", None, "rsa-1024"),
    ("rsa-8192.pkcs1.pem", None, "rsa-8192"),
    ("rsa-1024.openssh", None, "rsa-1024-openssh"),
    // EC in SEC1 form, plain and encrypted, and in PKCS#8.
    ("ec-256.sec1.pem", None, "ec-256"),
    ("ec-256.sec1-aes128.pem", Some(PASS), "ec-256"),
    ("ec-256.pkcs8-pkcs12-2des.pem", Some(PASS), "ec-256"),
    ("ec-256-params.sec1.pem", None, "ec-256-params"),
    ("ec-384.sec1.pem", None, "ec-384"),
    ("ec-384.sec1-aes256.pem", Some(PASS), "ec-384"),
    ("ec-384.pkcs8-pbes1-sha1des.pem", Some(PASS), "ec-384"),
    ("ec-521.sec1.pem", None, "ec-521"),
    ("ec-521.sec1-des3.pem", Some(PASS), "ec-521"),
    ("ec8-256.pkcs8.pem", None, "ec8-256"),
    ("ec8-256.pkcs8-enc.pem", Some(PASS), "ec8-256"),
    ("ec8-384.pkcs8.pem", None, "ec8-384"),
    ("ec8-384.pkcs8-enc.pem", Some(PASS), "ec8-384"),
    ("ec8-521.pkcs8.pem", None, "ec8-521"),
    ("ec8-521.pkcs8-enc.pem", Some(PASS), "ec8-521"),
    // ECDSA in OpenSSH form and PuTTY's.
    ("ecdsa-256.openssh", None, "ecdsa-256"),
    ("ecdsa-384.openssh", None, "ecdsa-384"),
    ("ecdsa-521.openssh", None, "ecdsa-521"),
    ("ecdsa-256-enc.openssh-enc", Some(PASS), "ecdsa-256-enc"),
    ("ecdsa-384-enc.openssh-enc", Some(PASS), "ecdsa-384-enc"),
    ("ecdsa-521-enc.openssh-enc", Some(PASS), "ecdsa-521-enc"),
    ("ecdsa-384.v3.ppk", None, "ecdsa-384"),
    ("ecdsa-384.v3-argon2i.ppk", Some(PASS), "ecdsa-384"),
    ("ecdsa-384.v2-enc.ppk", Some(PASS), "ecdsa-384"),
    ("ecdsa-521.v3-argon2d.ppk", Some(PASS), "ecdsa-521"),
    ("ecdsa-521.v2.ppk", None, "ecdsa-521"),
    // OpenSSH files encrypted with older ciphers.
    ("ed25519-3des.openssh-enc", Some(PASS), "ed25519-3des"),
    (
        "ed25519-chacha20.openssh-enc",
        Some(PASS),
        "ed25519-chacha20",
    ),
    // DSA from OpenSSL: PKCS#8 and the traditional form.
    ("dsa-1024.pkcs8.pem", None, "dsa-1024"),
    ("dsa-1024.pkcs8-enc.pem", Some(PASS), "dsa-1024"),
    ("dsa-1024.trad-aes256.pem", Some(PASS), "dsa-1024"),
    ("dsa-1024.pkcs8-pbes1-md5des.pem", Some(PASS), "dsa-1024"),
    ("dsa-1024.trad.pem", None, "dsa-1024"),
    ("dsa-1024.v2-enc.ppk", Some(PASS), "dsa-1024"),
    // From the ssh-key crate: OpenSSH keys and PuTTYgen's conversions.
    (
        "ssh-key-crate/id_dsa_1024",
        None,
        "ssh-key-crate/id_dsa_1024",
    ),
    (
        "ssh-key-crate/id_dsa_1024.ppk",
        None,
        "ssh-key-crate/id_dsa_1024",
    ),
    (
        "ssh-key-crate/id_dsa_1024_enc.ppk",
        Some(UPSTREAM_PASS),
        "ssh-key-crate/id_dsa_1024",
    ),
    (
        "ssh-key-crate/id_ecdsa_p256",
        None,
        "ssh-key-crate/id_ecdsa_p256",
    ),
    (
        "ssh-key-crate/id_ecdsa_p256.ppk",
        None,
        "ssh-key-crate/id_ecdsa_p256",
    ),
    (
        "ssh-key-crate/id_ecdsa_p256_enc.ppk",
        Some(UPSTREAM_PASS),
        "ssh-key-crate/id_ecdsa_p256",
    ),
    ("ssh-key-crate/id_ed25519", None, "ssh-key-crate/id_ed25519"),
    (
        "ssh-key-crate/id_ed25519.ppk",
        None,
        "ssh-key-crate/id_ed25519",
    ),
    (
        "ssh-key-crate/id_ed25519_enc.ppk",
        Some(UPSTREAM_PASS),
        "ssh-key-crate/id_ed25519",
    ),
    (
        "ssh-key-crate/id_rsa_3072",
        None,
        "ssh-key-crate/id_rsa_3072",
    ),
    (
        "ssh-key-crate/id_rsa_3072.ppk",
        None,
        "ssh-key-crate/id_rsa_3072",
    ),
    (
        "ssh-key-crate/id_rsa_3072.ppk2",
        None,
        "ssh-key-crate/id_rsa_3072",
    ),
    (
        "ssh-key-crate/id_rsa_3072_enc.ppk",
        Some(UPSTREAM_PASS),
        "ssh-key-crate/id_rsa_3072",
    ),
    (
        "ssh-key-crate/id_rsa_3072_enc.ppk2",
        Some(UPSTREAM_PASS),
        "ssh-key-crate/id_rsa_3072",
    ),
];

#[test]
fn every_fixture_imports_to_the_expected_key() {
    for &(file, pass, name) in ACCEPTED {
        let text = fixture(file);
        let key = sshkey::import(&text, pass).unwrap_or_else(|e| panic!("{file}: {e}"));
        let (public, fp) = expected(name);
        assert_eq!(key.public_key, public, "{file}");
        assert_eq!(key.fingerprint, fp, "{file}");
        // Stored as an unencrypted OpenSSH key that reads back the same.
        assert_eq!(
            sshkey::from_private(&key.private_key),
            Ok(key.clone()),
            "{file}"
        );
        if pass.is_none() {
            // A passphrase given for a plain key is ignored.
            assert_eq!(sshkey::import(&text, Some("unused")), Ok(key), "{file}");
        }
    }
}

#[test]
fn files_from_the_same_key_store_the_same_private_key() {
    let mut first: std::collections::HashMap<&str, String> = Default::default();
    for &(file, pass, name) in ACCEPTED {
        let key = sshkey::import(&fixture(file), pass).unwrap();
        let stored = first.entry(name).or_insert_with(|| key.private_key.clone());
        assert_eq!(
            *stored, key.private_key,
            "{file} differs from the first {name}"
        );
    }
}

/// The public key a PuTTY file carries in its Public-Lines.
fn ppk_public(text: &str) -> String {
    let mut lines = text.lines();
    let algorithm = lines.next().unwrap().split(": ").nth(1).unwrap();
    let count: usize = lines
        .find_map(|l| l.strip_prefix("Public-Lines: "))
        .unwrap()
        .parse()
        .unwrap();
    let b64: String = lines.take(count).collect();
    format!("{algorithm} {b64}")
}

#[test]
fn putty_keys_keep_the_public_key_in_the_file() {
    let mut seen = 0;
    for &(file, pass, _) in ACCEPTED {
        if file.contains(".ppk") {
            let text = fixture(file);
            let key = sshkey::import(&text, pass).unwrap();
            assert_eq!(key.public_key, ppk_public(&text), "{file}");
            seen += 1;
        }
    }
    assert_eq!(seen, 17);
}

#[test]
fn encrypted_fixtures_need_the_right_passphrase() {
    for &(file, pass, _) in ACCEPTED {
        if pass.is_none() {
            continue;
        }
        let text = fixture(file);
        assert_eq!(
            sshkey::import(&text, None),
            Err(SshKeyError::PassphraseNeeded),
            "{file}"
        );
        // About one wrong passphrase in 256 decrypts to valid padding;
        // each of these must still come back as a wrong passphrase. The
        // slow key derivations get fewer tries.
        let slow = file.contains("openssh") || file.ends_with(".ppk");
        let tries = if slow { 4 } else { 300 };
        for n in 0..tries {
            let wrong = format!("wrong {n}");
            assert_eq!(
                sshkey::import(&text, Some(&wrong)),
                Err(SshKeyError::WrongPassphrase),
                "{file} with {wrong:?}"
            );
        }
        assert_eq!(
            sshkey::import(&text, Some("")),
            Err(SshKeyError::WrongPassphrase),
            "{file} with an empty passphrase"
        );
    }
}

#[test]
fn unsupported_keys_say_why() {
    for (file, err) in [
        ("rsa-768.pkcs1.pem", SshKeyError::TooShort),
        ("ec-k256.sec1.pem", SshKeyError::Unsupported),
        ("ed448.pkcs8.pem", SshKeyError::Unsupported),
        ("ed448.v3.ppk", SshKeyError::Unsupported),
        ("dsa-2048.pkcs8.pem", SshKeyError::DsaSize),
    ] {
        assert_eq!(sshkey::import(&fixture(file), None), Err(err), "{file}");
    }
    // Known only once decrypted, and then not taken for a wrong passphrase.
    let text = fixture("dsa-2048.trad-aes256.pem");
    assert_eq!(sshkey::import(&text, Some(PASS)), Err(SshKeyError::DsaSize));
}

#[test]
fn public_key_files_are_refused_as_public_keys() {
    for file in [
        "ecdsa-256.pub",
        "dsa-1024.pub",
        "ssh-key-crate/id_rsa_3072.pub",
    ] {
        assert_eq!(
            sshkey::import(&fixture(file), None),
            Err(SshKeyError::PublicKey),
            "{file}"
        );
    }
}

#[test]
fn a_tampered_putty_file_is_refused() {
    let text = fixture("ssh-key-crate/id_ed25519.ppk");
    let tampered = text.replace("Comment: user@example.com", "Comment: someone else");
    assert_eq!(
        sshkey::import(&tampered, None),
        Err(SshKeyError::Unreadable)
    );
}

#[test]
fn security_keys_are_refused_for_now() {
    // An sk-ssh-ed25519 key as OpenSSH writes it, with a made-up key handle;
    // the private part only refers to the security key.
    let public = hushjar_core::sshkey::generate(sshkey::Algorithm::Ed25519).unwrap();
    let raw = sk_key(&public.public_key);
    assert_eq!(sshkey::import(&raw, None), Err(SshKeyError::SecurityKey));
}

/// Builds an unencrypted OpenSSH file holding an `sk-ssh-ed25519@openssh.com`
/// key whose public point is that of `ed25519_public`.
fn sk_key(ed25519_public: &str) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;
    let blob = b64
        .decode(ed25519_public.split(' ').nth(1).unwrap())
        .unwrap();
    let point = &blob[blob.len() - 32..];
    fn string(out: &mut Vec<u8>, s: &[u8]) {
        out.extend_from_slice(&(s.len() as u32).to_be_bytes());
        out.extend_from_slice(s);
    }
    let alg = b"sk-ssh-ed25519@openssh.com";
    let mut public = Vec::new();
    string(&mut public, alg);
    string(&mut public, point);
    string(&mut public, b"ssh:");
    let mut private = Vec::new();
    private.extend_from_slice(&[1, 2, 3, 4, 1, 2, 3, 4]); // check integers
    string(&mut private, alg);
    string(&mut private, point);
    string(&mut private, b"ssh:");
    private.push(1); // flags
    string(&mut private, b"made-up key handle");
    string(&mut private, b""); // reserved
    string(&mut private, b""); // comment
    let mut pad = 1;
    while !private.len().is_multiple_of(8) {
        private.push(pad);
        pad += 1;
    }
    let mut file = b"openssh-key-v1\0".to_vec();
    string(&mut file, b"none");
    string(&mut file, b"none");
    string(&mut file, b"");
    file.extend_from_slice(&1u32.to_be_bytes());
    string(&mut file, &public);
    string(&mut file, &private);
    let body = b64.encode(file);
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(70)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    format!(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n", // privacy:allow (PEM format marker, not a key)
        lines.join("\n")
    )
}
