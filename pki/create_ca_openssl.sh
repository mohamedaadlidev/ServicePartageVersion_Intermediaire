#!/usr/bin/env bash
# Démonstration OpenSSL AUTONOME ; les certificats du serveur applicatif sont générés
# automatiquement par cryptography pour une installation sans OpenSSL sous Windows.
set -euo pipefail
OUT="${1:-demo_openssl_ca}"
mkdir -p "$OUT"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -aes-256-cbc -out "$OUT/ca.key.pem"
openssl req -new -x509 -sha256 -days 365 -key "$OUT/ca.key.pem" \
 -subj '/O=ServicePartage local/CN=ServicePartage CA demonstration' -out "$OUT/ca.crt.pem"
openssl x509 -in "$OUT/ca.crt.pem" -noout -text
printf '\nCA OpenSSL de demonstration creee dans %s\n' "$OUT"
