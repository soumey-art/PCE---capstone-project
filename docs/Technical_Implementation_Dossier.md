# Team 2 — Technical Implementation Dossier

**Project:** CADT-DigitalGov & Pay — 5-Week Capstone
**Team:** Team 2, Asset, Configuration & Change Management
**Host:** t2-accm (Debian 13.6 LXC, Proxmox CT 122)
**Repository:** soumey-art/PCE---capstone-project
**Date:** 2026-12-10
**Version:** 1.0

## Table of contents

1. Executive summary
2. Mandate, scope and governing standards
3. Architecture and network placement
4. Threat model summary
5. Implementation by deliverable
6. Cross-team interface contracts
7. Verification and test results
8. Compliance mapping summary
9. Exceptions and residual risk
10. Operations and change control
11. Engineering findings and lessons learned
12. Appendices

## 1. Executive summary

Team 2 owned the asset, configuration and change management plane of the CADT-DigitalGov & Pay estate: what exists, how it must be configured, what may execute, what may ship, and how changes are reviewed. We delivered five artifacts.

- **Asset discovery and CMDB.** A scanner reconciles the declared inventory (11 hosts) against observed state and serves it as a token-authenticated read-only feed on port 8002.
- **Hardening baseline and drift audit.** An Ansible CIS role applies the secure configuration and `cis_audit.py` re-measures twelve CIS checks against the live host, each mapped to a NIST control.
- **Execution allowlist.** fapolicyd denies execution from `/tmp`, `/var/tmp`, `/dev/shm` and `/home` before its final allow, and a provisioning hook registers new binaries instead of leaving them broken.
- **Artifact signing and admission.** cosign key-based signing produces a verifiable signature for every released artifact, and a Kyverno policy states the admission rule that would reject anything unsigned.
- **Change and compliance record.** Branch protection, `CODEOWNERS`, two approvals and CI gates make the four artifacts above reversible and attributable.

The headline result is measured, not asserted. The CIS audit on `t2-ACCM` returned 9 pass, 0 fail and 3 documented exceptions (auditd, `kernel.*` sysctls and password quality), which is 100% of scored checks (`reports/cis_report.json`). Nine automated pytest tests pass. The scanner detected an undeclared host in 1.8 ms (`evidence/detect-01.log`). fapolicyd refused a dropped `/tmp` payload with `Operation not permitted` (exit 126) and incremented its denial counter (`evidence/fapolicyd-denial.log`). cosign reported `SELFTEST: PASS`, a signed file verifying and a single tampered byte rejected.

One limitation qualifies every figure above: T6's simulated zones were not yet reachable from our host, so all 11 declared assets report `observed:false`.

## 2. Mandate, scope and governing standards

Our charter was the configuration and inventory lifecycle: know what is deployed, define how it must be configured, prove the configuration held, control what may execute and what may be shipped, and record every change to those decisions. The governing control set was fixed for all deliverables: NIST SP 800-53 **CM-3** (configuration change control), **CM-6** (configuration settings), **CM-7(5)** (least functionality, allowlisting), **CM-8** (system component inventory) and **CM-14** (signed components); CIS Controls **1** (inventory and control of enterprise assets), **2** (inventory and control of software assets) and **4** (secure configuration); ISO/IEC 27002 **5.9** (inventory of information and other associated assets) and **8.9** (configuration management); and CSA CCM **CCC** (change control and configuration management). `docs/control-mapping.md` traces each control to its implementing file, evidence and graded test.

**In scope:** the SSH, password, session and kernel-parameter baseline; service and package minimisation; file permissions under `/etc`; IPv6 policy; patch automation; the execution allowlist; the declared-versus-observed CMDB; the read-only asset API and its frozen contract; artifact signing and the admission policy; and the documentation of all of the above.

**Out of scope:** the Proxmox host and its bootloader; host-level auditd configuration (T7); network segmentation and firewall rules (T6); the identity provider (T1); the application layer of the portal and banking services; and the Kubernetes cluster, which does not exist in the lab.

| Deliverable | Controls | Artifact |
|---|---|---|
| Asset discovery and CMDB | CM-8, CIS 1, ISO 27002 5.9 | `inventory.json`, `asset-discovery/scanner.py`, `asset-discovery/api.py` |
| Hardening baseline and drift audit | CM-6, CIS 4, ISO 27002 8.9, CM-3 | `hardening/playbooks/cis_levels.yml`, `hardening/audit/cis_audit.py` |
| Execution allowlist | CM-7(5), CIS 2 | `app-control/fapolicyd/30-team2.rules`, `app-control/fapolicyd/setup.sh` |
| Artifact signing and admission | CM-14, CIS 2 | `container-security/cosign/sign_and_verify.sh`, `container-security/admission-policies/verify-signed-images.yaml` |
| Change control and compliance record | CM-3, CSA CCM CCC | `.github/workflows/ci.yml`, `CODEOWNERS`, `docs/control-mapping.md` |

## 3. Architecture and network placement

Team 6 defines four trust zones, each with its firewall address on `.1`, plus a lab internet segment that is not a trust zone:

```
  lab internet 10.10.50.0/24 - not a trust zone, test traffic only

  +------------------------+    +------------------------+
  | Public DMZ             |    | Core Telecom           |
  | 10.10.10.0/24          |    | 10.10.20.0/24          |
  | fw 10.10.10.1          |    | fw 10.10.20.1          |
  |   portal        .10    |    |   api           .10    |
  |   idp           .11    |    |   llm-backend   .11    |
  |   ai-proxy      .12    |    |   idp-db        .12    |
  +------------------------+    +------------------------+

  +------------------------+    +------------------------+
  | Banking Enclave        |    | CADT Management        |
  | 10.10.30.0/24          |    | 10.10.40.0/24          |
  | fw 10.10.30.1          |    | fw 10.10.40.1          |
  |   banking-db    .10    |    |   log-collector .10    |
  |   ledger        .11    |    |   t2-assets     .11  <- T2 API host
  +------------------------+    |   jump-host     .15    |
                                +------------------------+
```

Inter-zone paths are T6's to define; T2 consumes the resulting addressing.

Our API host belongs to the management zone: logically `10.10.40.11` - the address T6 writes into its own configuration and `inventory.json` records - physically a Debian 13.6 LXC container (Proxmox CT 122) on the lab hypervisor. The container is privileged because the allowlist requires kernel-level exec interception: fapolicyd hooks the `execve` path, which an unprivileged container cannot instrument. The host provides 2 vCPU, 4 GB RAM and 20 GB disk, runs hostname `t2-accm`, and serves the API on port 8002 under the systemd unit `t2-assets`; the table below gives the three addresses it answers on.

| Layer | Address | Meaning |
|---|---|---|
| Logical (zones, CMDB) | `10.10.40.11` | `t2-assets`, zone `mgmt`, owner T2 - the address in T6's configuration |
| Transport (mesh) | `100.112.45.85` | tailnet endpoint that actually receives traffic on port 8002 |
| Physical (lab LAN) | `192.168.100.175` | Proxmox CT 122, Debian 13.6, used for deployment and local checks only |

This is a deliberate two-layer address model. `10.10.x` is the project datacenter: the vocabulary of the zone diagram, the inventory and every consumer's configuration, and what a routed deployment would use. `100.x` is the transport mesh, a WireGuard overlay that carries the bytes today because there is no route for `10.10.40.11` outside the diagram. Code sees the mesh address in exactly two places: the ingest allowlist `allowed_ingest_sources` in `config/t6_inputs.yaml` (which must match the source address as it arrives, not as the diagram describes it) and the consumer-facing base URL in `docs/interface-agreement.md`. Everywhere else - the CMDB, the contract, the tests, the reports - only logical `10.10.x` addresses appear, so moving onto the routed datacenter would need a configuration change, not a code change.

## 4. Threat model summary

We ran a STRIDE analysis over the T2 subsystem: the declared CMDB, the scanner and its API, the hardening baseline, the fapolicyd allowlist and the signing chain. The full 14-row table, with an asset and a severity per row, is in `docs/threat-model.md`; one line per letter follows.

| Letter | Threat | Control | Residual risk |
|---|---|---|---|
| Spoofing | A forged T6 push makes a rogue device look approved | Source allowlist, ±60 s timestamp, HMAC-SHA256 over the raw body (`asset-discovery/api.py`) | Two static addresses and a key shared with T6; no per-message nonce |
| Tampering | `inventory.json` edited to legitimise a host, or box configuration edited between runs | Two-approval PRs, `CODEOWNERS`, CI contract validation, one-way deploy, reproducible baseline | A plausible PR looks legitimate; a local edit survives until the next deploy |
| Repudiation | A token or HMAC action cannot be tied to a person | Per-consumer tokens, tailnet-only binding, `/etc/t2/t2.env` at mode 600 | Tokens are copyable and shared; the log shows a token was used, not who used it |
| Information disclosure | The feed enumerates the estate, and tokens cross the network in clear | Bearer auth, `/health` counts only, tailnet binding, WireGuard | No TLS at the application layer; one token-holding device reads the whole estate |
| Denial of service | A slow consumer starves the single worker, or a silent host is never seen | Read-only endpoints, freshness visible, push plus own-scan fallback, `ALERT: true` | No rate limiting; a host outside the swept subnets is invisible, so `0 rogue` is not "clean" |
| Elevation of privilege | A payload runs from a directory the denies miss, or root in the privileged LXC falls | fapolicyd denies for `/tmp`, `/var/tmp`, `/dev/shm`, `/home`; minimal services | The deny list is enumerative, a trusted interpreter can run attacker data, and the LXC shares the host kernel |

**Top three risks.** We ordered them by design effort, not by severity.

1. **Poisoning the T6 neighbour feed to hide a rogue device.** The feed is most consumers' only evidence, so a forged push is the shortest path from "exists" to "approved"; a compromised T6 host holds the key and an allowed address.
2. **CMDB tampering through a write path that authenticates nobody.** Git review proves a change was reviewed, not that it was correct: a plausible owner, zone and ticket passes every gate.
3. **Loss of non-repudiation from the shared administrative key.** One file holds the three tokens and the ingest key, so an action belongs to the team and to no individual.

## 5. Implementation by deliverable

### 5.1 Discovery, CMDB and asset API (CM-8)

**The problem.** An inventory is a claim until something observes the network. `inventory.json` declares 11 hosts across the four zones with an owner, an allowed-port list and, where known, a baseline MAC. It cannot say whether those hosts still exist, whether an unlisted host answers ARP on the same segment, or whether a declared host now listens on a port nobody approved. The only useful signal is the delta between the two.

**The design.** Git holds the declared state and the API process holds the observed state in memory; a scanner pass or a T6 push replaces it. Reconciliation is a pure function over the two mappings, with no network call and no disk access, so scanner, API and tests share one implementation. Each IP ends `approved`, `rogue` (observed, not declared), `missing` (declared, absent from a pass that saw other hosts) or `drifted` (MAC differs from the baseline, or a port outside `allowed_ports`).

All three routes are served on port 8002.

| Endpoint | Method | Authentication | What it returns |
|---|---|---|---|
| `/health` | GET | none, deliberately open for probes | `status`, `source`, `feed_age_seconds`, asset count - no asset data |
| `/api/v1/assets` | GET | `Authorization: Bearer` with `T3_TOKEN`, `T9_TOKEN` or `T6_TOKEN` | Contract v1 payload, schema-validated before it leaves |
| `/ingest/t6-neighbours` | POST | source allowlist, `X-T6-Timestamp` within ±60 s, `X-T6-Signature` = HMAC-SHA256 of the raw body with `T6_HMAC_KEY` | `{accepted: N}` |

The ingest gate runs as a route dependency in a fixed order: `403` for a source that is not `100.80.119.74` or `10.10.40.1`, then `409` for a missing or stale timestamp, then `401` for a bad signature. The HMAC is computed over the raw body bytes, so reformatting the JSON breaks the signature. Tokens are per consumer, live in `/etc/t2/t2.env` at mode 600 `root:root`, and reach the service through `EnvironmentFile`; only names appear in `.env.example`.

**The `observed` boolean, and the bug it fixed.** The first payload reported every declared host that a pass had not yet seen as `missing`. That is true and operationally wrong: a consumer reads `missing` as decommissioned and drops a live host before the first sweep finishes. Commit `c30eecd` made `missing` conditional on an observation having run at all. A declared-but-unseen host is now `approved` with `observed: false`, and the boolean tells the consumer which of the two situations it is looking at.

```json
{"version":"v1","generated_at":"2026-12-10T15:21:00Z","feed_age_seconds":null,
 "source":"mock","assets":[{"hostname":"t2-assets","ip":"10.10.40.11","mac":null,
 "owner":"T2","zone":"mgmt","status":"approved","observed":false,
 "last_seen":"2026-12-10T15:21:00Z","unexpected_ports":[]}]}
```

**The scanner.** One pass polls the feed, reconciles it and emits one JSON line per event with `ts`, `ALERT`, `ip`, `mac`, `status`, `observed` and `latency_ms`. It runs every 20 s (whole-set sweep every 60 s) and appends the same lines to `evidence/detect.log`. In LIVE mode it sweeps the configured subnets so the kernel resolves its neighbours; in MOCK mode it reads the local table and accepts a `--subnet` override. Freshness is visible on every payload; a feed older than 90 s (`feed_stale_after_s`) is stale, and the pass degrades to the fallback observation path rather than present old data as current, with `source` naming the path that answered.

**Measured result.** Detection latency landed between 1.8 ms and 2.3 ms on the box (Debian 13.6, privileged LXC), measured from the start of the pass to the emitted event. In `evidence/detect-01.log` an undeclared LAN host answered and produced:

```text
{"ts":"2026-12-10T15:21:00Z","ALERT":true,"ip":"192.168.100.14","mac":"5c:b4:7e:84:03:91","status":"rogue","observed":true,"latency_ms":1.8}
```

The nine pytest tests cover the four statuses, the unobserved case, the drift port, the latency stamp, the contract payload and both HMAC outcomes, so reconciliation is graded, not asserted in prose.

### 5.2 CIS Level 2 hardening and audit (CM-6)

We built two artifacts: `hardening/audit/cis_audit.py` to measure, and `hardening/playbooks/cis_levels.yml` with its role to change. We audited first, because the recorded "before" report is what makes the "after" claim checkable.

**The audit.** Twelve checks from the CIS Debian Linux 13 Benchmark subset, each mapped to a NIST SP 800-53 control. The script uses the standard library only, so it runs on a freshly built box, and a check never aborts the report: a missing file or binary becomes an `exception` carrying the error text. Exceptions leave the denominator, so they can neither earn a pass nor hide a gap. `--print` summarises, `--output` writes `reports/cis_report.json`, and that file is the evidence of record.

**The playbook.** `ansible-playbook -c local -i 'localhost,' hardening/playbooks/cis_levels.yml` runs against the box it is already on. The play asserts `os_family == 'Debian'`, and every task is guarded by a stat or package fact, so a re-run is safe on a container with no sshd, no pwquality and none of the legacy services.

**The sshd drop-in.** We wrote `/etc/ssh/sshd_config.d/10-cadt.conf` instead of editing `/etc/ssh/sshd_config`. The main file stays distro-owned, the change is one file with a header naming the playbook that wrote it, reverting is deleting it, and the drop-in wins because Debian's config includes the directory last and sshd keeps the first value it finds.

**The safety method.** On a remote box a bad sshd config is a lockout, not a failed task, so the change went through four steps. We ran `sshd -t` against the running configuration to confirm it was valid before touching anything. We pre-tested the proposed drop-in in a shadow configuration that only `Include`d the candidate file, so syntax and option errors surfaced while the live config was untouched. We kept two fallback sessions open throughout, one root shell and one unprivileged key session. And we ran `sshd -t` again after the write and before the restart, then confirmed key-based login still worked, because `PasswordAuthentication no` must not cost the key path.

| Check | Baseline | After remediation |
|---|---|---|
| `ssh-password-authentication` | fail - `PasswordAuthentication yes` | pass - `no` in `10-cadt.conf` |
| `ssh-x11-and-maxauthtries` | fail - `X11Forwarding yes`, `MaxAuthTries 6` | pass - `X11Forwarding no`, `MaxAuthTries 4` |
| `core-dumps` | fail - no `* hard core 0` | pass - `* hard core 0` in `limits.conf` |
| `ipv6-policy` | fail - `disable_ipv6 = 0` | pass - `disable_ipv6 = 1` |
| `ssh-permit-root-login`, `ssh-permit-empty-passwords`, `credential-file-permissions`, `etc-world-writable`, `legacy-services` | pass (5 checks) | pass (5 checks) |
| `password-quality`, `auditd`, `kernel-sysctls` | exception (3 checks) | exception (3 checks) |
| **Summary** | **5 pass / 4 fail / 3 exception = 55.6%** | **9 pass / 0 fail / 3 exception = 100.0%** |

The four fixes are exactly the four baseline failures the table records. The three exceptions are unchanged and deliberate, so 100.0% means nine scored checks passing, not that the box is fully CIS Level 2. The audit also remains a manual step, which is the residual risk we recorded.

### 5.3 Application allowlisting (CM-7(5))

We chose fapolicyd over a signature-based antivirus because allowlisting does
not depend on knowing the binary. A signature scanner can only refuse what
somebody has already described; an unknown binary dropped in `/tmp` matches
nothing and runs. An allowlist refuses execution from the directories we do not
trust and leaves the rest to a trust database built from package records.

The ruleset is four deny rules above a final allow
(`app-control/fapolicyd/30-team2.rules`). Execution is denied from `/tmp`,
`/var/tmp`, `/dev/shm` and `/home` with `deny_audit`, so the attempt is
recorded; everything left falls through to `allow perm=any all : all` and is
then checked against the trust database. fapolicyd evaluates top to bottom and
the first match wins, so the deny block must stay above the allow.

Getting the policy to compile took four fixes to the Debian packaging, each of
which failed silently. The package ships no `/etc/fapolicyd/rules.d` directory,
so our installer creates it. The sample rules inside it reference a Red Hat demo
user called `mock`, and compilation aborts when that user is absent; we move the
samples to `/root/fapolicyd-samples-backup` before enabling the unit.
`fagenrules`, the `ExecStartPre` compiler, only globs `*.rules`, so a file named
`30-team2.rule` is skipped without a warning, the ruleset comes out empty and
the daemon exits with "No rules in file". And `fapolicyd-cli --update` in 1.3.4
rebuilds nothing: it signals a running daemon through a FIFO in the unit's
`RuntimeDirectory`, so calling it before `systemctl start` fails with `ENOENT`.
We start first, then refresh, and treat a failed refresh as a warning: start-up
already built the database.

That start-up work is our second finding: a warm-up window of roughly four
seconds follows the start of the unit before enforcement holds, while it
compiles the policy, walks `/usr`, hashes the installed packages and only then
logs "Starting to listen for events". A payload run the moment the unit reports
`active` can still execute, so the script polls the journal before it self-tests.

The observed result was `/tmp/t2-payload.sh` refused with `/bin/sh: bad
interpreter: Operation not permitted`, exit 126, while the counters reported
`Permissive: false` and `Denied accesses: 2`. `deny_audit` hands events to the
kernel audit subsystem, host-global inside an LXC and collected nowhere, so
there is no journal line to point at; the evidence is the counters and a
reproducible `EPERM` (`evidence/fapolicyd-denial.log`).

### 5.4 Artifact integrity with cosign (CM-14)

Every artifact we publish — the container image and the release tarball — is
signed with a cosign key pair held on the build host, and an artifact whose
signature does not verify is not published. The pair lives in `/root/.cosign`
(`0700`, key `0600`, public key `0644`); the public half goes to T4 and T9 and
into the admission policy, the private half is never copied, committed or
printed.

We pinned cosign to v2.6.6 deliberately. Upstream v3.1.6 removed
`sign-blob --output-signature` in favour of `--bundle`, which v3 requires with
`--new-bundle-format`; on a v3 binary our signing step fails outright. The
migration is documented in `container-security/cosign/README.md`: replace
`--output-signature <target>.sig` with `--bundle <target>.bundle` and switch
`verify-blob` from `--signature` to `--bundle`.

The offline tradeoff is deliberate and it costs something. The lab has no
network path to the transparency log, so signing runs with `--tlog-upload=false`
and verification with `--insecure-ignore-tlog=true`. Verification therefore
accepts a signature that is genuinely ours without proof that it was publicly
logged, so a compromised key could sign artifacts that were never logged and we
would accept them. In CI both flags should be dropped so that verification
requires a Rekor entry.

The self-test is our evidence: the script signs a temporary file, verifies it,
appends one byte and requires verification to fail; it reported
`SELFTEST: PASS`. The production form of the same check is the Kyverno `ClusterPolicy`
`require-cosign-key-signature`, which rejects any Pod whose image is not signed
by our public key, with `validationFailureAction: Enforce` and `required: true`
so a missing signature fails rather than skips. There is no cluster here, so the
demonstrated control is the CI gate — the same key, the same verification, one
step earlier at build time; the policy is YAML-validated in CI and moves to
admission time unchanged once a cluster exists.

### 5.5 Change control (CM-3)

Everything that defines the subsystem is in Git: the inventory, the fapolicyd
ruleset, the Ansible baseline, the workflows and the documentation. The declared
state of the estate *is* `inventory.json`, and nothing is registered by hand on
the box, so every change to the CMDB is a reviewed commit. `register.sh` appends
an entry atomically, re-validates the document and prints the diff for review
instead of writing silently.

`main` is protected: no direct pushes, two approvals per pull request, required
status checks and `CODEOWNERS` review. The checks are what the workflow actually
runs — `yamllint`, a byte-compile of the asset service, JSON-Schema validation
of `inventory.json` and a sample payload, and the pytest suite. The Ansible
baseline is syntax-checked before review.

The emergency path is narrow. An urgent fix may be applied directly on the box
during an incident, but deployment is one-way (`rsync --delete`), so the next
deploy reverts anything not committed and reviewed; the fix must land as a pull
request before the next release.

One thing was outstanding: the repository had not been pushed beyond its
initial commit, so no pull request had been opened and no approval or
status-check evidence existed, although branch protection was configured and the
gate implemented in `.github/workflows/ci.yml`.

## 6. Cross-team interface contracts

The feed exposes the three endpoints specified in 5.1, with the same gates and
status codes. `GET /health` is unauthenticated by design so uptime checks need
no secret. `GET /api/v1/assets` requires `Authorization: Bearer <token>` with a
per-consumer token and refuses a missing or invalid one with `401`.
`POST /ingest/t6-neighbours` gates on the source allowlist (`403`),
`X-T6-Timestamp` within ±60 s (`409`) and `X-T6-Signature` as the HMAC-SHA256 of
the raw body (`401`).

The payload contract is `contracts/assets.schema.json` (JSON Schema, draft
2020-12) carrying `"version": "v1"`. Within v1 change is additive only — new
optional fields, new enum values a consumer tolerates; removing or renaming a
field, changing a type or a required list is a v2. Any change gets two weeks'
written notice to T3, T6 and T9 with the schema diff, and is recorded in
`CHANGELOG.md`. Freshness is committed alongside it: `feed_age_seconds` on both
endpoints, a 90 s staleness threshold, and 99% availability in working hours with
under five seconds of downtime per restart.

Consumers address the service at two URLs: `http://100.112.45.85:8002` on the
tailnet (supported) and `http://192.168.100.175:8002` for the lab network only.
Tokens are issued per consumer out of band. `asset-discovery/mock_server.py`
serves the same three routes from a fixed five-asset dataset (three approved
hosts, one drifted, one rogue); it is unauthenticated and never evidence.

| Counterpart | T2 provides | T2 receives |
|---|---|---|
| T3 | Contract v1 feed, `/health` freshness, per-consumer token | Asset queries, contract feedback |
| T6 | Ingest endpoint with allowlist, timestamp window and HMAC key | Neighbour pushes, zone coverage |
| T9 | Feed payload, `evidence/detect.log`, `reports/` exports | Evidence requirements, interop sign-off |

## 7. Verification and test results

| Check | Result | Evidence |
|---|---|---|
| pytest suite | 9 passed | `python -m pytest asset-discovery -q` |
| `GET /health` | 200 | deploy verification step (`curl`) |
| `GET /api/v1/assets` without token | 401 | `assets-no-token:401` |
| `GET /api/v1/assets` with token | 200 | `assets-with-token:200`; `evidence/interop.log` |
| Ingest from a non-allowlisted source | 403 | `curl` from an unlisted host |
| Ingest with no signature header | 401 | manual HMAC matrix |
| Ingest with a stale timestamp | 409 | manual HMAC matrix |
| Ingest with a bad signature | 401 | `test_ingest_rejects_bad_signature` |
| Ingest, signed and fresh | 200 | `test_ingest_accepts_good_signature` |
| fapolicyd self-test | exit 126, `Operation not permitted` | `evidence/fapolicyd-denial.log` |
| `fapolicyd-cli --check-status` | `Permissive: false`, `Denied accesses: 2` | same log |
| cosign self-test | `SELFTEST: PASS`, tampered file rejected | `sign_and_verify.sh selftest` |
| Detection latency | 1.8 ms | `evidence/detect-01.log` |
| CIS compliance after remediation | 100% (9 pass, 0 fail, 3 exception) | `reports/cis_report.json` |
| `t2-assets.service` | enabled and active | `systemctl is-enabled` / `is-active` |
| Proxmox snapshots | `s1-deployed`, `cis-hardened` exist | host snapshot list |

The table is not uniformly green: the three CIS exceptions (auditd, `kernel.*`
sysctls, password quality) were reported as exceptions, not counted as passes,
so the figure was computed over the nine scored checks. The two "manual HMAC
matrix" rows were exercised by hand with `curl`. The fapolicyd rows proved
enforcement through counters and a reproducible `EPERM`, not an audit record
(see 5.3). The snapshot row proved rollback to the deployed and hardened
states only.

## 8. Compliance mapping summary

We kept the summary short: one row per control, the requirement, the artifact and openable evidence. The full table, with scope notes, remained in `docs/control-mapping.md`.

| Control | Requirement | Artifact | Evidence |
|---|---|---|---|
| CM-3 | Changes were reviewed and recorded | Git, two-approval rule, `register.sh`, CI | Commit `982ec9b`; printed `inventory.json` diff; CI workflow defined, no PR run captured |
| CM-6 | Settings were defined and verified | `cis_levels.yml`, `cis_audit.py` | `reports/cis_report.json`: 9 pass, 0 fail, 3 exception, 100.0 |
| CM-7(5) | Only trusted binaries executed | `30-team2.rules`, `setup.sh` | `fapolicyd-denial.log`: PASS, `Permissive: false`, two denials, EPERM |
| CM-8 | Inventory was accurate; drift detected | `inventory.json`, `scanner.py`, `cmdb.py`, `api.py` | `reports/assets-for-t3.*`; `detect.log`; 9 pytest tests |
| CM-14 | Only signed components were published | `sign_and_verify.sh`, `verify-signed-images.yaml` | `SELFTEST: PASS`; tampered byte rejected; `reports/cosign.pub` |
| CIS 1.1/1.2 | Updates were automated; package baseline minimal | Role tasks; `unattended-upgrades`; legacy package removal | First-run play recap; legacy packages absent |
| CIS 2.5 | Unnecessary services were stopped and disabled | Role service tasks; `cis_audit.py` | `cis_report.json` entry `legacy-services`: `pass` |
| CIS 4.1 | Audit daemon installed and enabled | `cis_audit.py`; documented exception | `auditd`: `exception`, `host-global in LXC` |
| ISO 27002 5.9 | Assets had owner, zone and ports | `inventory.json`, `assets.schema.json`, `cmdb.py` | `GET /api/v1/assets` payload; `reports/assets-for-t3.json` |
| ISO 27002 8.9 | Configuration was baselined and monitored | `cis_levels.yml`, `cis_audit.py`, Git | `cis_report.json`; commits per setting |
| CSA CCM CCC | A change policy governed changes | `README.md`, `CODEOWNERS`, CI | Branch protection and two approvals configured; CI workflow defined |

The CIS result was the densest evidence in the set: 9 pass, 0 fail and 3 exception across 12 checks, with Section 9 carrying their reasons.

## 9. Exceptions and residual risk

We disclosed these exceptions and residual risks rather than a clean sheet. Each also appeared in `docs/control-mapping.md`, `docs/threat-model.md` or `docs/interface-agreement.md`; "exception" meant the control could not be measured or did not apply, and "residual" meant it worked but left a known gap.

| ID | Item | Type | Justification | Compensating control |
|---|---|---|---|---|
| EX-1 | pwquality package absent | Exception | `libpam-pwquality` and `pwquality.conf` were absent on Debian 13.6; CIS 5.3.1 returned an exception | SSH password authentication was disabled; the setting applied only where the file existed |
| EX-2 | auditd host-global in LXC | Exception | The container shared the host audit subsystem (`systemd-detect-virt`: `lxc`) | Host auditd and journald to T7; reported `exception`, never `pass` |
| EX-3 | `kernel.*` sysctls not namespaced | Exception | A container could not set them for itself; a pass would measure only the hypervisor | The Proxmox host owned the values; the audit named the limitation |
| RR-1 | fapolicyd four-second warm-up window | Residual | Enforcement began four seconds after start while the daemon built its trust database | `setup.sh` waited for `Starting to listen for events`, then required a `/tmp` payload to fail |
| RR-2 | Offline tlog verification tradeoff | Residual | `--tlog-upload=false` and `--insecure-ignore-tlog=true` accepted a key signature without Rekor inclusion | Key 0600; public key to T4/T9; CI verified before publish; networked CI required Rekor |
| RR-3 | Shared administrative SSH key held by five members | Residual | Five members held one key, breaking per-user attribution (AU-10) | Tailnet-only reach contained exposure; key rotation scheduled at project close |
| TMP-1 | Declared-but-unobserved assets | Temporary | T6 zones were unreachable, so the T3 export showed every declared host as `observed: false` and `approved` | Signed T6 push was the intended observation source; contract and export exposed the flag |
| OP-1 | DHCP address not reserved | Operational | `192.168.100.175` was a lease that could change | `100.112.45.85` was the supported address; reservation recommended |

The platform limits were `exception` rows in the CIS report, the residual risks appeared in the threat model with severity, and the shared-key limitation entered the interface agreement before sign-off; we preferred a smaller, truthful score to a full green board.

## 10. Operations and change control

We deployed to `/opt/t2` on `root@192.168.100.175` with the safe rsync command below. The `--delete` flag removed files deleted from the repository, so exclusions protected state outside Git.

```sh
rsync -az --delete --exclude .venv --exclude .git --exclude .pytest_cache \
      --exclude .env --exclude reports --exclude evidence \
      "/home/noobcachy/Documents/PCE/Final Project/repo-work/" \
      root@192.168.100.175:/opt/t2/
```

`.env` stayed out because the real secrets lived at `/etc/t2/t2.env` (mode 600, root:root); we moved them there after an earlier `rsync --delete` destroyed a token file that lived inside the deploy target.

The deploy completed only after the suite passed and the service restarted: `pytest asset-discovery -q` ran nine tests, `systemctl restart t2-assets` followed, and the health checks returned 200 for `/health`, 401 for `/api/v1/assets` without a token and 200 with `T3_TOKEN`. The API listened on 8002.

We kept three snapshots on Proxmox: `s0-clean` was the pre-deployment Debian 13.6 container, `s1-deployed` the state after the first successful deploy and service verification, and `cis-hardened` the state after the Ansible baseline and re-audit. The ladder gave us rollback points, but we did not treat snapshots as backups. The thin pool held 557 GiB of volumes in a 475 GiB pool, so snapshots competed for overcommitted space; a full pool would have stalled writes in CT 122 and could invalidate the rollback points. We pruned snapshots and kept configuration reproducible from Git and the playbook.

## 11. Engineering findings and lessons learned

Debian's fapolicyd package shipped rules that did not compile: the samples in `/etc/fapolicyd/rules.d` referenced a `mock` user, and the extension trap was worse - `fagenrules` concatenated only files matching `*.rules`, so a file named `30-team2.rule` was silently skipped, the compiled ruleset came out empty and the daemon exited with `No rules in file`.

`fapolicyd-cli --update` was not a static database edit: in fapolicyd 1.3.4 it opened `/run/fapolicyd/fapolicyd.fifo`, a RuntimeDirectory the unit created only when the service started, so running it before start failed with ENOENT every time.

cosign v3 removed `sign-blob --output-signature` in favour of `--bundle`, which v3 required together with `--new-bundle-format`; v3 failed the signing step outright, so we pinned v2.6.6 and took the migration path recorded in 5.4. That kept signing offline, but verification accepted a valid key signature without proof of Rekor inclusion, a tradeoff we documented.

Fourth, the platform itself. An unprivileged LXC returned EPERM on fanotify, so fapolicyd could not enforce an allowlist without privilege; CT 122 was privileged for that reason. Separately, ARP did not cross the T6 firewall, so a central scan could not supply MAC addresses for the T6 zones. Reconciliation had to come from the zone owner's neighbour feed through the signed `/ingest/t6-neighbours` route, with our own scan as fallback for the reachable lab segment.

Four lessons transferred beyond this build. First, we learned to prove enforcement with an action that must fail, not with a configuration file; the `/tmp` payload exiting 126 proved more than a green daemon status. Second, we learned to pin security tooling and re-test upgrades, because flags were an API and a removed flag became an outage. Third, we learned to record an unmeasurable control as an exception with its reason, and to keep exceptions out of the compliance denominator. Fourth, we learned to design discovery around reachability: identity data had to come from the segment owner that saw the traffic.

## 12. Appendices

**Artefact index**

| Path | Purpose |
|---|---|
| `contracts/assets.schema.json` | Contract v1 schema |
| `inventory.json` | Declared CMDB: owner, zone, ports |
| `config/t6_inputs.yaml` | Source mode, subnets, intervals, ingest allowlist |
| `deploy/systemd/t2-assets.service` | systemd unit definition |
| `asset-discovery/api.py` | Three routes, token gate, signed ingest |
| `asset-discovery/cmdb.py` | Declared-versus-observed reconciliation |
| `asset-discovery/scanner.py` | Neighbour observation and event emission |
| `asset-discovery/mock_server.py` | Consumer test dataset |
| `hardening/audit/cis_audit.py` | Twelve-check CIS audit with exceptions |
| `hardening/playbooks/cis_levels.yml` | Ansible Level 2-lite baseline |
| `app-control/fapolicyd/setup.sh` | Rule install, warm-up wait, self-test |
| `container-security/cosign/sign_and_verify.sh` | Keygen, sign, verify, selftest |
| `docs/exceptions-register.md` | Disclosed exceptions with justification, compensating control and owner |
| `evidence/` | Detection and denial logs |
| `reports/` | CIS report, asset exports, public key |

**Control ID index**

| Control | Where implemented |
|---|---|
| CM-3 | `README.md`, `CODEOWNERS`, CI, `register.sh` |
| CM-6 | `cis_levels.yml`, `cis_ubuntu` role, `cis_audit.py` |
| CM-7(5) | `30-team2.rules`, `setup.sh` |
| CM-8 | `inventory.json`, `cmdb.py`, `scanner.py`, `api.py` |
| CM-14 | `sign_and_verify.sh`, `verify-signed-images.yaml` |
| CIS 1.1/1.2 | `cis_ubuntu` role tasks |
| CIS 2.5 | Role service tasks; `legacy-services` check |
| CIS 4.1 | `auditd` check; `control-mapping.md` exception |
| ISO 27002 5.9 | `inventory.json`, schema, `cmdb.py` |
| ISO 27002 8.9 | `cis_levels.yml`, `cis_audit.py`, Git |
| CSA CCM CCC | `README.md`, `CODEOWNERS`, CI |
| AU-10 | `api.py` token gate; interface agreement section 7 |

**Evidence index**

| File | What it proved |
|---|---|
| `reports/cis_report.json` | 9 pass, 0 fail, 3 exception, 100.0 |
| `evidence/fapolicyd-denial.log` | PASS, `Permissive: false`, two denials, EPERM |
| `evidence/detect.log` | Status, `ALERT`, latency per event |
| `evidence/detect-01.log` | Lab pass empty; LAN showed rogues |
| `evidence/interop.log` | 200 from deployed `/api/v1/assets` |
| `reports/assets-for-t3.json` | Contract export with `observed: false` |
| `reports/cosign.pub` | Public key for T4/T9 |

