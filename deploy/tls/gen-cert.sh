#!/usr/bin/env bash
# Regenerate the T2 API server certificate. Run on t2-accm.
# The PRIVATE key stays in /etc/t2/tls (mode 600) and is never committed;
# only the public certificate is published so consumers can pin it.
set -euo pipefail
DIR="${1:-/etc/t2/tls}"
install -d -m 700 "$DIR"
openssl req -x509 -newkey rsa:3072 -sha256 -days 825 -nodes \
  -keyout "$DIR/t2-accm.key" -out "$DIR/t2-accm.crt" \
  -subj "/CN=t2-accm/O=Project CADT/OU=Team 2 ACCM" \
  -addext "subjectAltName=DNS:t2-accm,DNS:t2-accm.tail838181.ts.net,IP:100.112.45.85,IP:10.10.40.11,IP:127.0.0.1"
chmod 600 "$DIR/t2-accm.key"
chmod 644 "$DIR/t2-accm.crt"
openssl x509 -in "$DIR/t2-accm.crt" -noout -subject -dates -fingerprint -sha256
