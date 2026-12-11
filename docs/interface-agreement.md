# Interface agreement - Team 2 asset feed (v1)

**Status:** ready for signature · **Version:** 1.0 · **Provider:** Team 2 (T2)
**Consumers:** T3 (dashboard/reporting), T6 (network discovery), T9 (evidence)

This agreement fixes the address, the endpoints, the authentication, the payload
contract and the freshness expectations of the T2 asset feed. It is versioned
together with the contract file; the consumers sign it before integrating.

## 1. Server

| Item | Value |
|---|---|
| Host name | `t2-accm` (`hostname` on the box: `t2-ACCM`) |
| Tailnet address (preferred) | `100.112.45.85` |
| LAN address (lab only) | `192.168.100.175` |
| Service | `t2-assets.service`, port `8002` (HTTP), port `8444` (HTTPS, `t2-assets-tls.service`) |
| Ingest | `POST /ingest/t6-neighbours`, HMAC-SHA256 over `timestamp + "." + body` |
| Spec | [`docs/ingest-spec.md`](ingest-spec.md) — v1.1 |
| Code location | `/opt/t2` |
| Secrets file | `/etc/t2/t2.env` (mode 600, root:root) |
| Platform | Debian 13 (trixie), privileged LXC |

Consumers address the service on port `8002` (HTTP) or `8444` (HTTPS with the
certificate in `deploy/tls/t2-accm.crt`). The tailnet address is the
supported one: the LAN address exists only for the lab network and is not
routed from T6's zones.

## 2. Logical and physical addressing

The CMDB speaks in logical, zoned addresses; the service is reached at a
physical address. The two must not be confused when T6 configures its push.

| Logical (inventory / zones) | Role | Physical endpoint |
|---|---|---|
| `10.10.40.11` | `t2-assets`, zone `mgmt`, owner `T2` - the address T6 writes in its own configuration | `t2-accm` = `100.112.45.85` (tailnet) / `192.168.100.175` (LAN) |
| `10.10.40.1` | zone gateway that T6 may push from | appears in the ingest allowlist as-is |
| `100.80.119.74` | T6's tailnet node (push source) | appears in the ingest allowlist as-is |

> T6's `10.10.40.11` is the **logical** feed address. Traffic from T6 must leave
> on the tailnet and arrive at `100.112.45.85:8002`; there is no route for
> `10.10.40.11` outside the logical diagram. The ingest allowlist
> (`config/t6_inputs.yaml`, `allowed_ingest_sources`) is matched on the source
> address as it arrives, which is why both `10.10.40.1` and `100.80.119.74` are
> listed.

## 3. Endpoints

| Endpoint | Method | Auth | Success | Failure |
|---|---|---|---|---|
| `/health` | GET | none (deliberately open for uptime checks) | `200` `{status, source, feed_age_seconds, assets}` | `5xx` only if the process is down |
| `/api/v1/assets` | GET | `Authorization: Bearer <token>` - `T3_TOKEN`, `T9_TOKEN` or `T6_TOKEN` | `200` contract v1 payload | `401` missing/invalid token; `500` if the payload would violate the schema |
| `/ingest/t6-neighbours` | POST | T6 only: source on the allowlist, `X-T6-Timestamp` within ±60 s, `X-T6-Signature` = HMAC-SHA256 of the raw body with `T6_HMAC_KEY` | `200` `{accepted: N}` | `403` source not allowed; `409` stale/missing timestamp; `401` bad signature |

Tokens are issued per consumer. They are **not** written in this document: they
live in `/etc/t2/t2.env` on the server and are handed to T3, T6 and T9
individually, out of band (in person or over a channel approved for secrets),
never by email, chat or a Git commit.

## 4. Contract and versioning

* Contract file: `contracts/assets.schema.json` (JSON Schema, draft 2020-12).
* Contract version: `v1`, carried in the payload as `"version": "v1"`.
* Changes: **additive only** within `v1` - new optional fields, new enum values
  where a consumer must tolerate them. Removing or renaming a field, changing a
  type or a required list is a `v2`.
* Notice: **two weeks** written notice to T3, T6 and T9 before any contract
  change is deployed, with the diff of the schema attached.
* Record: every contract change is logged in `CHANGELOG.md` with the version and
  the date, and lands through a reviewed pull request (CM-3).
* A consumer that cannot parse the payload should treat it as an incident and
  report it to T2 rather than silently dropping fields.

## 5. Freshness and availability

| Metric | Commitment |
|---|---|
| Scanner poll interval | 20 s (`poll_interval_s`), full sweep every 60 s |
| Feed staleness threshold | 90 s (`feed_stale_after_s`) - louder than that is an incident |
| Visible age | `feed_age_seconds` on `/health` and on `/api/v1/assets` |
| Detection latency | `latency_ms` on every detection event (`evidence/detect.log`) |
| Ingest timestamp window | ±60 s (replay outside the window is rejected with `409`) |
| Availability target | 99% during the project's working hours; deployed changes announced in advance |
| Maintenance | restart via `systemctl restart t2-assets`; expected downtime < 5 s |

Consumers should poll `/health` and treat `feed_age_seconds > 90` as the feed
being stale, and poll `/api/v1/assets` at a rate no faster than once per 20 s.

## 6. Mock availability

`asset-discovery/mock_server.py` serves the same three routes from a fixed
dataset - three approved hosts, one drifted host with an unexpected port, one
rogue device - so T3, T6 and T9 can build and test without the lab:

```sh
cd asset-discovery && python mock_server.py      # uvicorn on 127.0.0.1:8002
```

The mock is unauthenticated by design (no tokens configured) and exists to let
consumers build against the contract before the live feed is reachable. It must
never be used as evidence.

## 7. Shared-credential risk (AU-10)

The three bearer tokens are independent secrets, but they are stored in one
file, `/etc/t2/t2.env`, and were issued by one team: **an action taken with a
token cannot be attributed to a person** (AU-10, non-repudiation). Accepted
mitigations:

* the API binds to the tailnet, so a leaked token is useless off the tailnet;
* `/health` needs no credential and reveals no asset data;
* the ingest path carries a second, independent secret (`T6_HMAC_KEY`) and a
  timestamp, so a replayed or forged push fails even with a stolen bearer token;
* every token is rotated before the project closes, and the file is reissued;
* tokens are never logged, never committed and never echoed by the tooling
  (`cis_audit.py --api-key` reads the value from the environment by default).

Residual risk: with a shared file there is no per-human audit trail; this is
accepted for a lab of this size and recorded in `docs/threat-model.md`.

## 8. Signatures

By signing, each consumer confirms the address mapping in section 2, the endpoint
and auth behaviour in section 3, the contract version policy in section 4 and the
freshness thresholds in section 5.

| Consumer | Name | Date | Signature |
|---|---|---|---|
| T3 |  |  |  |
| T6 |  |  |  |
| T9 |  |  |  |

Provider acknowledgement: Team 2 keeps the service, the contract and the secrets
described above; changes follow the two-week notice rule.
