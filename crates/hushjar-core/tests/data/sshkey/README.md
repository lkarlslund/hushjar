# SSH key fixtures

Throwaway keys made for the tests in `tests/sshkey_formats.rs`; none was
ever used anywhere. The passphrase of every encrypted file is
`fixture pass`, except the copied upstream files below (`123`).

The "BEGIN" line of each PEM and OpenSSH file ends in
` privacy:allow (throwaway test key)` for the commit hook that keeps private
keys out of commits. The tests strip it before reading a file; do the same
before giving a file to another tool: `sed 's/ privacy:allow.*//'`.

For each key, `NAME.pub` is the public key without comment and `NAME.fp` its
SHA256 fingerprint. They come from `ssh-keygen -y` and `ssh-keygen -l` (OpenSSH
10.6) on the plain file, except for DSA, which OpenSSH 10 cannot read:
`gen-ppk.py` writes those with Python's `cryptography` package.

- `generate.sh` made every `.pem` and `.openssh*` file with OpenSSL 4.1.1 and
  OpenSSH 10.6, and lists the command behind each. Running it again
  replaces all keys.
- `ssh-key-crate/` holds test vectors copied unchanged (apart from the
  marker) from the `ssh-key` crate 0.7.0-rc.12 (`tests/examples`, MIT
  licence in `LICENSE-MIT`): OpenSSH keys made by ssh-keygen and their
  PuTTYgen conversions, `.ppk` (version 3, Argon2id) and `.ppk2` (version 2),
  plain and encrypted.
- `gen-ppk.py` wrote the other `.ppk` files from the format specification
  (<https://the.earth.li/~sgtatham/putty/latest/htmldoc/AppendixC.html>),
  with `cryptography`, `hashlib`, `hmac` and the reference `argon2` tool, from
  the keys `generate.sh` made: P-384 and P-521 keys in version 3 (plain,
  Argon2i, Argon2d) and version 2 (plain, encrypted), an RSA key (Argon2id),
  a DSA key (version 2, encrypted) and an Ed448 key, which is refused.

Refused on purpose: `rsa-768.pkcs1.pem` (too short), `ec-k256.sec1.pem`
(secp256k1), `ed448.*`, and `dsa-2048.*` (SSH's DSA signs only with 1024-bit
keys).
