#!/usr/bin/env bash
# Verify a restored T2 asset feed.
#
# Usage:
#   bash deploy/verify.sh [BASE_URL]          # default http://127.0.0.1:8002
#   T2_TOKEN=<token> bash deploy/verify.sh    # also check the authenticated feed
#
# Prints PASS/FAIL per check (SKIP when a check cannot run) and exits 1 if any
# check failed. /health needs no secret; /api/v1/assets needs a bearer token and
# is only checked when T2_TOKEN is set.
set -uo pipefail

BASE_URL="${1:-http://127.0.0.1:8002}"
BASE_URL="${BASE_URL%/}"
TOKEN="${T2_TOKEN:-}"
EXPECTED_ASSETS=11

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCHEMA="${SCRIPT_DIR}/../contracts/assets.schema.json"

PAYLOAD="$(mktemp)"
trap 'rm -f "$PAYLOAD"' EXIT

failures=0

pass() { printf 'PASS  %s\n' "$1"; }
fail() { printf 'FAIL  %s\n' "$1"; failures=$((failures + 1)); }
skip() { printf 'SKIP  %s\n' "$1"; }

# one_line <text> keeps a multi-line curl error on the single FAIL line.
one_line() { printf '%s' "$1" | tr '\n' ' '; }

# request <url> [curl args...] -> sets HTTP_CODE and BODY
request() {
    local url="$1"
    shift
    local response
    response="$(curl -sS --max-time 10 -w $'\n%{http_code}' "$@" "$url" 2>&1)"
    HTTP_CODE="${response##*$'\n'}"
    BODY="${response%$'\n'*}"
}

printf 'Verifying %s\n' "$BASE_URL"

# 1. /health must answer 200 and report the asset count, without a token.
request "${BASE_URL}/health"
if [ "$HTTP_CODE" != "200" ]; then
    fail "health: expected 200, got ${HTTP_CODE} ($(one_line "$BODY"))"
elif ! printf '%s' "$BODY" | grep -q '"assets"'; then
    fail "health: 200 but no \"assets\" field in $(one_line "$BODY")"
else
    pass "health: 200 and reports assets ($(one_line "$BODY"))"
fi

# 2. /api/v1/assets with a bearer token: 200, exactly EXPECTED_ASSETS assets.
if [ -z "$TOKEN" ]; then
    skip "assets: T2_TOKEN not set, authenticated feed not checked"
else
    request "${BASE_URL}/api/v1/assets" -H "Authorization: Bearer ${TOKEN}"
    if [ "$HTTP_CODE" != "200" ]; then
        fail "assets: expected 200 with a bearer token, got ${HTTP_CODE} ($(one_line "$BODY"))"
    else
        printf '%s' "$BODY" >"$PAYLOAD"
        count="$(python3 - "$PAYLOAD" <<'PY'
import json
import sys

try:
    document = json.load(open(sys.argv[1]))
except (OSError, json.JSONDecodeError) as exc:
    print(f"error: {exc}")
else:
    print(len(document.get("assets") or []))
PY
)"
        if [ "$count" = "$EXPECTED_ASSETS" ]; then
            pass "assets: 200 and ${count} assets"
        else
            fail "assets: 200 but asset count is ${count}, expected ${EXPECTED_ASSETS}"
        fi

        # 3. The payload must satisfy the published contract.
        if [ ! -f "$SCHEMA" ]; then
            fail "schema: ${SCHEMA} not found"
        elif ! python3 -c 'import jsonschema' >/dev/null 2>&1; then
            skip "schema: jsonschema not installed, contract not validated"
        elif python3 -m jsonschema -i "$PAYLOAD" "$SCHEMA" >/dev/null 2>&1; then
            pass "schema: payload validates against contracts/assets.schema.json"
        else
            fail "schema: payload violates contracts/assets.schema.json"
        fi
    fi
fi

if [ "$failures" -ne 0 ]; then
    printf '%d check(s) failed\n' "$failures"
    exit 1
fi

printf 'All checks passed\n'
