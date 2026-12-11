# T6 → T2 neighbour push — interface specification v1

Everything below was verified against the running code on `t2-accm` on
2026-12-11; the response codes in §5 are copied from actual responses, not
from intent.

- Endpoint: `POST http://t2-accm:8002/ingest/t6-neighbours`
  (also `http://100.112.45.85:8002`, logically `10.10.40.11`)
- Body schema: [`contracts/t6-ingest.schema.json`](../contracts/t6-ingest.schema.json)
- Example payload: [`config/examples/t6-neighbours.example.json`](../config/examples/t6-neighbours.example.json)
- Helper: [`deploy/t6-push.sh`](../deploy/t6-push.sh) (signs and sends from t6-firewall)

## 1. Transport and encryption

The listener is **plain HTTP on port 8002** — no TLS termination. This is
deliberate: every packet between `t6-firewall` and `t2-accm` travels inside the
Tailscale mesh, which is WireGuard, so the transport is already encrypted and
peer-authenticated. Adding a second TLS layer would protect the payload from
nobody, because both endpoints are the same two hosts the tunnel already binds.

What TLS would still give you is application-level authenticity against a
compromised tunnel peer. That is what the HMAC in §3 does, and it does it
without a certificate authority or a shared trust store.

If your policy requires TLS anyway, say so: `uvicorn` supports
`--ssl-keyfile/--ssl-certfile`, and enabling it costs us one service restart.

## 2. Request

| Header | Required | Value |
|---|---|---|
| `Content-Type` | yes | `application/json` |
| `X-T6-Timestamp` | yes | Unix epoch **seconds**, integer. Rejected if more than **60 s** from T2's clock. |
| `X-T6-Signature` | yes | `HMAC-SHA256(key = T6_HMAC_KEY, msg = raw request body)`, lowercase hex |

The signature covers the **exact bytes on the wire**. Do not re-serialise the
JSON between signing and sending, or the digest will not match.

Body:

```json
{ "neighbours": [ { "ip": "10.10.20.10", "mac": "02:00:00:00:20:10",
                    "interface": "br-core", "last_seen": "2026-12-11T07:40:00Z" } ] }
```

| Field | Required | Notes |
|---|---|---|
| `ip` | **yes** | IPv4. This is the primary key. |
| `mac` | no | omit or `null` when the neighbour is reached through a router |
| `interface` | no | your observing interface, e.g. `br-core` |
| `last_seen` | no | ISO-8601 UTC; omit and T2 stamps receipt time |

Unknown fields are rejected (`additionalProperties: false`), so a typo in a
field name fails loudly instead of being silently ignored.

## 3. Signing, from the shell

```bash
TS=$(date +%s)
SIG=$(openssl dgst -sha256 -hmac "$T6_HMAC_KEY" -hex < payload.json | sed 's/.*= //')

curl -sS -X POST http://t2-accm:8002/ingest/t6-neighbours \
  -H 'Content-Type: application/json' \
  -H "X-T6-Timestamp: $TS" \
  -H "X-T6-Signature: $SIG" \
  --data-binary @payload.json
```

`deploy/t6-push.sh` does exactly this. `--data-binary` matters: `-d` strips
newlines and breaks the digest.

## 4. Source authorisation

Independently of the signature, the caller's IP must be on
`allowed_ingest_sources` in `config/t6_inputs.yaml`:

```yaml
allowed_ingest_sources: [100.80.119.74, 10.10.40.1]
```

`100.80.119.74` is `t6-firewall`'s tailnet address; `10.10.40.1` is its logical
gateway address. A push from any other source is refused before the body is
read, so a leaked key alone is not enough to inject data.

## 5. Responses — verified, in this order

Checks run in this order, so a caller never learns which check failed beyond
the first one that fails.

| # | Situation | Status | Body |
|---|---|---|---|
| 0 | source not on the allowlist | `403` | `{"detail":"source 100.x.y.z is not on the ingest allowlist"}` |
| 5 | timestamp missing or unparsable | `409` | `{"detail":"missing or unparsable X-T6-Timestamp"}` |
| 5 | timestamp outside ±60 s | `409` | `{"detail":"X-T6-Timestamp outside the 60s window"}` |
| 4 | HMAC mismatch | `401` | `{"detail":"bad X-T6-Signature"}` |
| 7 | body fails schema (`ip` missing) | `422` | `{"detail":[{"type":"missing","loc":["body","neighbours",0,"ip"],...}]}` |
| 1 | valid push | `200` | `{"accepted":2}` |
| 2 | identical push resent | `200` | `{"accepted":2}` |
| 3 | one existing ip updated | `200` | `{"accepted":1}` |
| 8 | `{"neighbours":[]}` | `200` | `{"accepted":0}` |

`accepted` counts entries **in the request**, not rows changed.

## 6. Duplicates and updates

The observation store is a map keyed on `ip`.

- **Re-sending the same entry is idempotent.** Same `accepted` count, no
  duplication, `last_seen` takes the value you send (or receipt time).
- **Sending an `ip` again replaces its record.** New `mac`, `interface` or
  `last_seen` overwrite the old values for that key.
- **Only what you send changes.** Addresses absent from a push are *not*
  removed and are *not* marked stale.

### Two limitations you should design around

1. **No expiry.** An observed host that disappears stays `observed: true`
   indefinitely, because nothing ages it out. Mitigation on your side: send
   the full current neighbour table each push, which is what we are asking for
   — a full table makes absence meaningful. Per-entry delta pushes will drift.
2. **The observation store is in memory.** A restart of `t2-assets` clears it
   and every host reverts to `observed: false` until your next push. Declared
   state is safe (it lives in Git); only observations are volatile. Our
   recovery runbook covers this: push once after any restore.

## 7. What a push does to our feed

- `GET /api/v1/assets` → `source` becomes `t6_push`
- each pushed `ip` that matches a declared asset flips to `status: approved`,
  `observed: true`
- an `ip` we have never declared appears as `status: rogue`
- a declared `ip` you never push stays `status: missing`, `observed: false`
- `GET /health` → `feed_age_seconds` resets to 0

Note the deliberate split: `/health.source` reports the **configured** feed
mode (`MOCK`/`LIVE`), while `/api/v1/assets.source` reports where the **last
observation** actually came from. Do not read `/health.source` as liveness of
the feed — use `feed_age_seconds`.

## 8. Smoke test, in order

1. `curl -s http://t2-accm:8002/health` → expect `200`
2. Send `config/examples/t6-neighbours.example.json` → expect
   `{"accepted":8}`
3. `curl -s -H "Authorization: Bearer $TOKEN" http://t2-accm:8002/api/v1/assets`
   → `source: t6_push`, and each of the eight IPs `observed: true`
4. Re-send the same file → still `{"accepted":8}`, no duplicates
5. Change one MAC and re-send → `accepted` unchanged, that record updated
