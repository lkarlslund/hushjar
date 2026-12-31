#!/usr/bin/env bash
# Makes the SSH key fixtures in this folder with the real tools: OpenSSL 4.1
# and OpenSSH 10.6 (which no longer makes or reads DSA keys). The keys are
# throwaway test keys made for these tests; the passphrase of every encrypted
# file made here is "fixture pass". Running it again replaces every key, so it
# only needs to run when fixtures are added.
#
# The PuTTY fixtures come from elsewhere, see README.md: the upstream ones
# were copied, and gen-ppk.py writes the others from the format
# specification. Run it after this script.
#
# Each key's expected public key (NAME.pub, without comment) and SHA256
# fingerprint (NAME.fp) come from `ssh-keygen -y` and `ssh-keygen -l` on the
# plain file, except for DSA, which OpenSSH 10 cannot read: gen-ppk.py writes
# those with Python's cryptography package.
set -euo pipefail
cd "$(dirname "$0")"
pass="fixture pass"

# PEM files carry no comment, so ssh-keygen prints none.
expect() { # NAME FILE
  chmod 600 "$2"
  ssh-keygen -y -f "$2" | awk '{print $1" "$2}' >"$1.pub"
  ssh-keygen -l -E sha256 -f "$1.pub" | awk '{print $2}' >"$1.fp"
}

# RSA in PKCS#1 ("traditional") form, plain and with each legacy PEM cipher.
openssl genrsa -traditional -out rsa-2048.pkcs1.pem 2048
expect rsa-2048 rsa-2048.pkcs1.pem
for c in aes128 aes192 aes256 des3; do
  openssl rsa -in rsa-2048.pkcs1.pem -traditional -"$c" -passout "pass:$pass" \
    -out "rsa-2048.pkcs1-$c.pem"
done
# Single DES needs OpenSSL's legacy provider.
openssl rsa -provider legacy -provider default -in rsa-2048.pkcs1.pem \
  -traditional -des -passout "pass:$pass" -out rsa-2048.pkcs1-des.pem
openssl genrsa -traditional -out rsa-1024.pkcs1.pem 1024
expect rsa-1024 rsa-1024.pkcs1.pem
openssl genrsa -traditional -out rsa-8192.pkcs1.pem 8192
expect rsa-8192 rsa-8192.pkcs1.pem
# Too short to be accepted.
openssl genrsa -traditional -out rsa-768.pkcs1.pem 768

# EC keys in SEC1 form ("BEGIN EC PRIVATE KEY"), plain and encrypted.
for curve in 256:prime256v1 384:secp384r1 521:secp521r1; do
  bits=${curve%%:*} name=${curve#*:}
  openssl ecparam -genkey -name "$name" -noout -out "ec-$bits.sec1.pem"
  expect "ec-$bits" "ec-$bits.sec1.pem"
done
openssl ec -in ec-256.sec1.pem -aes128 -passout "pass:$pass" -out ec-256.sec1-aes128.pem
openssl ec -in ec-384.sec1.pem -aes256 -passout "pass:$pass" -out ec-384.sec1-aes256.pem
openssl ec -in ec-521.sec1.pem -des3 -passout "pass:$pass" -out ec-521.sec1-des3.pem
# Without -noout the EC PARAMETERS block comes first.
openssl ecparam -genkey -name prime256v1 -out ec-256-params.sec1.pem
expect ec-256-params ec-256-params.sec1.pem
# A curve SSH does not use.
openssl ecparam -genkey -name secp256k1 -noout -out ec-k256.sec1.pem

# EC keys in PKCS#8, plain and encrypted.
for bits in 256 384 521; do
  openssl genpkey -algorithm EC -pkeyopt "ec_paramgen_curve:P-$bits" -out "ec8-$bits.pkcs8.pem"
  expect "ec8-$bits" "ec8-$bits.pkcs8.pem"
  openssl pkcs8 -topk8 -v2 aes-256-cbc -passout "pass:$pass" \
    -in "ec8-$bits.pkcs8.pem" -out "ec8-$bits.pkcs8-enc.pem"
done
# The PKCS#1 key wrapped as PKCS#8.
openssl pkcs8 -topk8 -nocrypt -in rsa-2048.pkcs1.pem -out rsa-2048.pkcs8.pem
# Older PKCS#8 encryption schemes: PBES2 with triple DES and SHA-1,
# PKCS#12's SHA-1 with triple DES (OpenSSL 1.0's default) and with two-key
# triple DES, and PBES1 with single DES. The last three need the legacy
# provider for their ciphers or hashes.
openssl pkcs8 -topk8 -v2 des3 -v2prf hmacWithSHA1 -passout "pass:$pass" \
  -in rsa-2048.pkcs1.pem -out rsa-2048.pkcs8-pbes2-des3.pem
openssl pkcs8 -topk8 -v1 PBE-SHA1-3DES -passout "pass:$pass" \
  -in rsa-2048.pkcs1.pem -out rsa-2048.pkcs8-pkcs12-3des.pem
legacy=(-provider legacy -provider default)
openssl pkcs8 -topk8 -v1 PBE-SHA1-2DES "${legacy[@]}" -passout "pass:$pass" \
  -in ec-256.sec1.pem -out ec-256.pkcs8-pkcs12-2des.pem
openssl pkcs8 -topk8 -v1 PBE-SHA1-DES "${legacy[@]}" -passout "pass:$pass" \
  -in ec-384.sec1.pem -out ec-384.pkcs8-pbes1-sha1des.pem
# Ed448 is not supported.
openssl genpkey -algorithm ed448 -out ed448.pkcs8.pem

# DSA: openssl writes PKCS#8; `pkey -traditional` gives "BEGIN DSA PRIVATE KEY".
# SSH signs only with 1024-bit keys with a 160-bit q (RFC 4253), which
# OpenSSL makes when asked; a 2048-bit key shows the refusal.
openssl genpkey -genparam -algorithm DSA -pkeyopt dsa_paramgen_bits:1024 \
  -pkeyopt dsa_paramgen_q_bits:160 -out dsa-1024.params
openssl gendsa -out dsa-1024.pkcs8.pem dsa-1024.params
rm dsa-1024.params
openssl pkey -in dsa-1024.pkcs8.pem -traditional -out dsa-1024.trad.pem
openssl pkey -in dsa-1024.pkcs8.pem -traditional -aes256 -passout "pass:$pass" \
  -out dsa-1024.trad-aes256.pem
openssl pkcs8 -topk8 -v2 aes-256-cbc -passout "pass:$pass" \
  -in dsa-1024.pkcs8.pem -out dsa-1024.pkcs8-enc.pem
openssl pkcs8 -topk8 -v1 PBE-MD5-DES "${legacy[@]}" -passout "pass:$pass" \
  -in dsa-1024.pkcs8.pem -out dsa-1024.pkcs8-pbes1-md5des.pem
openssl dsaparam -genkey -noout -out dsa-2048.pkcs8.pem 2048
openssl pkey -in dsa-2048.pkcs8.pem -traditional -aes256 -passout "pass:$pass" \
  -out dsa-2048.trad-aes256.pem

# OpenSSH keys. ssh-keygen writes a .pub next to each, replaced by expect.
keygen() { # FILE ARGS...
  local f=$1
  shift
  rm -f "$f" "$f.pub"
  ssh-keygen -q -C "" -f "$f" "$@"
  rm -f "$f.pub"
}
for bits in 256 384 521; do
  keygen "ecdsa-$bits.openssh" -t ecdsa -b "$bits" -N ""
  expect "ecdsa-$bits" "ecdsa-$bits.openssh"
  keygen "ecdsa-$bits-enc.openssh-enc" -t ecdsa -b "$bits" -N "$pass"
  chmod 600 "ecdsa-$bits-enc.openssh-enc"
  ssh-keygen -y -P "$pass" -f "ecdsa-$bits-enc.openssh-enc" | awk '{print $1" "$2}' >"ecdsa-$bits-enc.pub"
  ssh-keygen -l -E sha256 -f "ecdsa-$bits-enc.pub" | awk '{print $2}' >"ecdsa-$bits-enc.fp"
done
keygen rsa-1024.openssh -t rsa -b 1024 -N ""
expect rsa-1024-openssh rsa-1024.openssh
# Older OpenSSH ciphers for the key file itself.
for c in 3des-cbc chacha20-poly1305@openssh.com; do
  n=ed25519-${c%%-*}
  keygen "$n.openssh-enc" -t ed25519 -N "$pass" -Z "$c"
  chmod 600 "$n.openssh-enc"
  ssh-keygen -y -P "$pass" -f "$n.openssh-enc" | awk '{print $1" "$2}' >"$n.pub"
  ssh-keygen -l -E sha256 -f "$n.pub" | awk '{print $2}' >"$n.fp"
done

python3 -I gen-ppk.py

# The commit hook that keeps private keys out of commits skips lines that
# say "privacy:allow"; the tests strip it before reading a file. Strip it
# too before giving a file to another tool: sed 's/ privacy:allow.*//'
sed -i -E 's/^(-----BEGIN [A-Z ]*PRIVATE KEY-----)$/\1 privacy:allow (throwaway test key)/' \
  ./*.pem ./*.openssh* ssh-key-crate/id_dsa_1024 ssh-key-crate/id_ecdsa_p256 \
  ssh-key-crate/id_ed25519 ssh-key-crate/id_rsa_3072
