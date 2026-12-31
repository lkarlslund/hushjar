#!/usr/bin/env python3
"""Writes the PuTTY (.ppk) fixtures that the copied upstream files do not
cover, straight from the format specification
(https://the.earth.li/~sgtatham/putty/latest/htmldoc/AppendixC.html), and the
expected public keys and fingerprints of the DSA and upstream keys.

Independent of Hushjar's reader: Python's cryptography package reads the
source keys (made by generate.sh) and does AES-256-CBC, hashlib and hmac do
the hashes, and the reference argon2 command-line tool derives the v3 keys.
Run it after generate.sh, from anywhere:

    python3 -I gen-ppk.py
"""

import base64
import hashlib
import hmac
import os
import re
import subprocess
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

HERE = Path(__file__).resolve().parent
PASS = b"fixture pass"


def string(b: bytes) -> bytes:
    return len(b).to_bytes(4, "big") + b


def mpint(n: int) -> bytes:
    if n == 0:
        return string(b"")
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    if b[0] & 0x80:
        b = b"\0" + b
    return string(b)


def lines64(b: bytes) -> list[str]:
    s = base64.b64encode(b).decode()
    return [s[i : i + 64] for i in range(0, len(s), 64)]


def fingerprint(blob: bytes) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def load(name: str):
    data = re.sub(rb" privacy:allow[^\n]*", b"", (HERE / name).read_bytes())
    if data.startswith(b"-----BEGIN OPENSSH"):
        return serialization.load_ssh_private_key(data, None)
    return serialization.load_pem_private_key(data, None)


def blobs(key) -> tuple[str, bytes, bytes]:
    """The algorithm name, public blob and PPK private blob of a key."""
    if isinstance(key, rsa.RSAPrivateKey):
        n = key.private_numbers()
        pub = string(b"ssh-rsa") + mpint(n.public_numbers.e) + mpint(n.public_numbers.n)
        priv = mpint(n.d) + mpint(n.p) + mpint(n.q) + mpint(pow(n.q, -1, n.p))
        return "ssh-rsa", pub, priv
    if isinstance(key, dsa.DSAPrivateKey):
        n = key.private_numbers()
        p = n.public_numbers.parameter_numbers
        pub = string(b"ssh-dss") + mpint(p.p) + mpint(p.q) + mpint(p.g) + mpint(n.public_numbers.y)
        return "ssh-dss", pub, mpint(n.x)
    if isinstance(key, ec.EllipticCurvePrivateKey):
        curve = {"secp256r1": "nistp256", "secp384r1": "nistp384", "secp521r1": "nistp521"}[key.curve.name]
        alg = "ecdsa-sha2-" + curve
        point = key.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
        pub = string(alg.encode()) + string(curve.encode()) + string(point)
        return alg, pub, mpint(key.private_numbers().private_value)
    if isinstance(key, ed448.Ed448PrivateKey):
        raw_pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        raw = key.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
        )
        return "ssh-ed448", string(b"ssh-ed448") + string(raw_pub), mpint(int.from_bytes(raw, "little"))
    raise TypeError(type(key))


def argon2(flavour: str, salt: bytes, memory: int, passes: int, lanes: int) -> bytes:
    flag = {"Argon2id": "-id", "Argon2i": "-i", "Argon2d": "-d"}[flavour]
    out = subprocess.run(
        ["argon2", salt.decode(), flag, "-t", str(passes), "-k", str(memory), "-p", str(lanes), "-l", "80", "-r"],
        input=PASS,
        capture_output=True,
        check=True,
    )
    return bytes.fromhex(out.stdout.decode().strip())


def write_ppk(out: str, source: str, version: int, kdf: str | None, comment: str = "fixture key") -> None:
    """kdf None: unencrypted. Version 2 ignores the flavour of kdf."""
    alg, pub, priv = blobs(load(source))
    encryption = "none" if kdf is None else "aes256-cbc"
    header = [f"PuTTY-User-Key-File-{version}: {alg}", f"Encryption: {encryption}", f"Comment: {comment}"]
    header += [f"Public-Lines: {len(lines64(pub))}"] + lines64(pub)
    if kdf is not None:
        priv += os.urandom(-len(priv) % 16)
    if version == 3:
        if kdf is None:
            cipher_key = iv = mac_key = b""
        else:
            # The reference tool takes the salt as text, so it is printable.
            salt = base64.b32encode(os.urandom(10)).decode().encode()
            memory, passes, lanes = 8192, 13, 1
            material = argon2(kdf, salt, memory, passes, lanes)
            cipher_key, iv, mac_key = material[:32], material[32:48], material[48:]
            header += [
                f"Key-Derivation: {kdf}",
                f"Argon2-Memory: {memory}",
                f"Argon2-Passes: {passes}",
                f"Argon2-Parallelism: {lanes}",
                f"Argon2-Salt: {salt.hex()}",
            ]
        digest = hashlib.sha256
    else:
        word = b"" if kdf is None else PASS
        cipher_key = (hashlib.sha1(b"\0\0\0\0" + word).digest() + hashlib.sha1(b"\0\0\0\1" + word).digest())[:32]
        iv = bytes(16)
        mac_key = hashlib.sha1(b"putty-private-key-file-mac-key" + word).digest()
        digest = hashlib.sha1
    mac_input = string(alg.encode()) + string(encryption.encode()) + string(comment.encode()) + string(pub) + string(priv)
    mac = hmac.new(mac_key, mac_input, digest).hexdigest()
    stored = priv
    if kdf is not None:
        enc = Cipher(algorithms.AES(cipher_key), modes.CBC(iv)).encryptor()
        stored = enc.update(priv) + enc.finalize()
    body = header + [f"Private-Lines: {len(lines64(stored))}"] + lines64(stored) + [f"Private-MAC: {mac}"]
    (HERE / out).write_text("\n".join(body) + "\n")


def write_expected(name: str, key) -> None:
    alg, pub, _ = blobs(key)
    (HERE / f"{name}.pub").write_text(f"{alg} {base64.b64encode(pub).decode()}\n")
    (HERE / f"{name}.fp").write_text(fingerprint(pub) + "\n")


# DSA keys, which OpenSSH 10 cannot read.
write_expected("dsa-1024", load("dsa-1024.pkcs8.pem"))

# Fingerprints of the upstream keys, from the public key files that came with them.
for pub in sorted((HERE / "ssh-key-crate").glob("*.pub")):
    blob = base64.b64decode(pub.read_text().split()[1])
    pub.with_suffix(".fp").write_text(fingerprint(blob) + "\n")

write_ppk("ecdsa-384.v3.ppk", "ecdsa-384.openssh", 3, None)
write_ppk("ecdsa-384.v3-argon2i.ppk", "ecdsa-384.openssh", 3, "Argon2i")
write_ppk("ecdsa-521.v3-argon2d.ppk", "ecdsa-521.openssh", 3, "Argon2d")
write_ppk("ecdsa-521.v2.ppk", "ecdsa-521.openssh", 2, None)
write_ppk("ecdsa-384.v2-enc.ppk", "ecdsa-384.openssh", 2, "v2")
write_ppk("rsa-2048.v3-argon2id.ppk", "rsa-2048.pkcs1.pem", 3, "Argon2id")
write_ppk("dsa-1024.v2-enc.ppk", "dsa-1024.pkcs8.pem", 2, "v2")
write_ppk("ed448.v3.ppk", "ed448.pkcs8.pem", 3, None)
