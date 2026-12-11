#!/usr/bin/env bash
# Sign and send one neighbour push to T2. Run this ON t6-firewall.
#   T6_HMAC_KEY must be in the environment (never in the repo, never in history).
#   ./t6-push.sh payload.json [http://t2-accm:8002]
set -euo pipefail
BODY_FILE="${1:?usage: t6-push.sh payload.json [base-url]}"
BASE="${2:-http://t2-accm:8002}"
: "${T6_HMAC_KEY:?T6_HMAC_KEY is not set}"

TS="$(date +%s)"
# digest covers "timestamp.raw_body" so a captured body cannot be replayed
# with a refreshed timestamp.
SIG="$( { printf '%s.' "$TS"; cat "$BODY_FILE"; } \
        | openssl dgst -sha256 -hmac "$T6_HMAC_KEY" -hex | sed 's/.*= //')"

curl -sS -X POST "$BASE/ingest/t6-neighbours" \
  -H 'Content-Type: application/json' \
  -H "X-T6-Timestamp: $TS" \
  -H "X-T6-Signature: $SIG" \
  --data-binary "@$BODY_FILE" \
  -w '\nHTTP %{http_code}\n'
