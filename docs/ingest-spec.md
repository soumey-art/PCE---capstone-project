# T6 → T2 neighbour push — interface specification **v1.1**

Every status code and payload below was captured from the running service on
2026-12-11. Nothing here is aspirational.

**Changes from v1.0** (both requested by T6, both implemented and tested):

1. `mode: "snapshot"` — the push is the complete observed set, so a host that
   vanishes stops being reported as observed. Plus observation expiry.
2. The HMAC now covers `timestamp + "." + body`, so a captured body cannot be
   replayed with a refreshed timestamp.

- Endpoint: `POST http://t2-accm:8002/ingest/t6-neighbours` (HTTPS: §1)
- Schema: [`contracts/t6-ingest.schema.json`](../contracts/t6-ingest.schema.json)
- Example: [`config/examples/t6-neighbours.example.json`](../config/examples/t6-neighbours.example.json)
- Helper: [`deploy/t6-push.sh`](../deploy/t6-push.sh)

## 1. Transport: HTTP today, HTTPS available now

| Port | Scheme | Status | Use |
|---|---|---|---|
| 8002 | HTTP | live | controlled integration test (T6's stated preference) |
| 8444 | **HTTPS** | live, tested | final deployment, when T6 authorises the port |

The TLS listener runs alongside the plain one, so enabling HTTPS does not
interrupt the integration or require a coordinated restart.

Certificate: `deploy/tls/t2-accm.crt`, self-signed, RSA-3072, SHA-256,
valid to 2029-03-15, SANs `t2-accm`, `t2-accm.tail838181.ts.net`,
`100.112.45.85`, `10.10.40.11`, `127.0.0.1`.

```
SHA-256 fingerprint:
46:B0:04:5A:C0:3D:CA:D2:B2:51:0A:BD:85:62:1B:FD:50:E3:D7:E5:57:EB:4E:21:C9:65:09:55:03:33:11:15
```

T6 should pin that fingerprint (`--pinnedpubkey`/`--cacert`) rather than
disabling verification. We hold the private key; only the public certificate is
published. Regeneration: `deploy/tls/gen-cert.sh` on `t2-accm`.

Do **not** trust the certificate because it exists — verify the fingerprint out
of band before pinning it.

## 2. Request

| Header | Required | Value |
|---|---|---|
| `Content-Type` | yes | `application/json` |
| `X-T6-Timestamp` | yes | Unix epoch **seconds**. Rejected if more than **60 s** from T2's clock. |
| `X-T6-Signature` | yes | `HMAC-SHA256(key = T6_HMAC_KEY, msg = <timestamp> + "." + raw_body)`, lowercase hex |

The timestamp is **inside** the digest. Refreshing `X-T6-Timestamp` on a
captured body therefore invalidates the signature — that is the replay defence.

The signature covers the exact bytes on the wire. Do not re-serialise the JSON
between signing and sending.

Body:

```json
{
  "mode": "snapshot",
  "ttl_seconds": 600,
  "neighbours": [
    { "ip": "10.10.20.10", "mac": "02:00:00:00:20:10",
      "interface": "br-core", "last_seen": "2026-12-11T07:40:00Z" }
  ]
}
```

| Field | Required | Notes |
|---|---|---|
| `neighbours[].ip` | **yes** | IPv4, primary key |
| `neighbours[].mac` | no | omit or `null` when routed |
| `neighbours[].interface` | no | your observing interface |
| `neighbours[].last_seen` | no | ISO-8601 UTC; omit and T2 stamps receipt |
| `mode` | no | `snapshot` (recommended) or `upsert` (default) |
| `ttl_seconds` | no | per-push expiry override; `0` disables expiry for this push |

Unknown fields are rejected, so a typo fails loudly.

## 3. Signing, from the shell

```bash
TS=$(date +%s)
SIG=$( { printf '%s.' "$TS"; cat payload.json; } \
       | openssl dgst -sha256 -hmac "$T6_HMAC_KEY" -hex | sed 's/.*= //')

curl -sS -X POST http://t2-accm:8002/ingest/t6-neighbours \
  -H 'Content-Type: application/json' \
  -H "X-T6-Timestamp: $TS" \
  -H "X-T6-Signature: $SIG" \
  --data-binary @payload.json
```

`printf '%s.' "$TS"` emits the timestamp and the dot with **no trailing
newline**, which is exactly what the server hashes. `--data-binary` keeps the
body bytes intact; `-d` would strip newlines and break the digest.
`deploy/t6-push.sh` does all of this.

## 4. Source authorisation

Independent of the signature, the caller IP must be in
`allowed_ingest_sources` (`config/t6_inputs.yaml`):

```yaml
allowed_ingest_sources: [100.80.119.74, 10.10.40.1]
```

A leaked key is therefore not sufficient to inject data. Ask us to add an
address before you change egress.

## 5. Responses — verified, in check order

| # | Situation | Status | Body |
|---|---|---|---|
| 0 | source not allowlisted | `403` | `{"detail":"source <ip> is not on the ingest allowlist"}` |
| 5 | timestamp missing/unparsable | `409` | `{"detail":"missing or unparsable X-T6-Timestamp"}` |
| 5 | timestamp outside ±60 s | `409` | `{"detail":"X-T6-Timestamp outside the 60s window"}` |
| 4 | HMAC mismatch | `401` | `{"detail":"bad X-T6-Signature"}` |
| 4 | replayed body, refreshed timestamp | `401` | `{"detail":"bad X-T6-Signature"}` |
| 7 | body fails schema | `422` | `{"detail":[{"type":"missing","loc":["body","neighbours",0,"ip"],…}]}` |
| 1 | snapshot, 2 hosts | `200` | `{"accepted":2,"mode":"snapshot"}` |
| 2 | snapshot again, 1 host | `200` | `{"accepted":1,"mode":"snapshot"}` |
| 3 | upsert adds a host | `200` | `{"accepted":1,"mode":"upsert"}` |
| 8 | `ttl_seconds: 0` | `200` | `{"accepted":1,"mode":"upsert"}` |

`accepted` counts entries in the request, not rows changed.

## 6. Snapshot, upsert and expiry

| `mode` | Effect |
|---|---|
| `upsert` (default) | only the `ip` keys in this push are replaced; anything else is untouched |
| **`snapshot`** | every previously **pushed** T6 observation is discarded first, then the push is applied |

With `snapshot`, absence becomes meaningful: a host that is no longer in your
neighbour table reverts to `status: missing`, `observed: false` on our next read.
This is the mode to use with your 5-minute heartbeat.

Observations also expire. Each pushed entry carries `received_at` and
`expires_at = received_at + ttl`. Past `expires_at` the entry stops counting
even if no newer push arrives, so a dead T6 cannot leave our CMDB asserting
live hosts forever.

- Default TTL: `observation_ttl_s: 600` in `config/t6_inputs.yaml`
- 600 s tolerates two missed 5-minute heartbeats before hosts revert to `missing`
- Override per push with `ttl_seconds`; `0` means "never expires" (discouraged)

Unexpired observations are counted in `GET /health` as `observations_active`.

## 7. What a push does to our feed

- `GET /api/v1/assets` → `source` becomes `t6_push`
- pushed `ip` matching a declared asset → `approved`, `observed: true`
- pushed `ip` we never declared → `rogue`
- declared `ip` absent from a snapshot → `missing`, `observed: false`
- `GET /health` → `feed_age_seconds` resets, `observations_active` reflects live entries

`/health.source` reports the **configured** mode (`MOCK`/`LIVE`);
`/api/v1/assets.source` reports where the **last observation** came from. Use
`feed_age_seconds` for liveness, not `source`.

Observations are held in memory. A restart clears them and every host reverts to
`observed: false` until your next heartbeat — 5 minutes, given your interval.
Declared state lives in Git and is unaffected.

## 8. Smoke test

1. `curl -s http://t2-accm:8002/health` → `200`
2. Send your own snapshot (not our example file) → `{"accepted":N,"mode":"snapshot"}`
3. `GET /api/v1/assets` → `source: t6_push`, your hosts `observed: true`
4. Add one entry, re-send the snapshot → `accepted` grows by one, nothing duplicates
5. Remove that entry, re-send → it returns to `missing` and stays gone
6. HTTPS: `curl --cacert deploy/tls/t2-accm.crt https://t2-accm:8444/health`
