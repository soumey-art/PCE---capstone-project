# Threat model - asset and configuration subsystem (STRIDE)

Scope: the T2 subsystem on `t2-accm` - the declared CMDB (`inventory.json`), the
scanner and the asset API, the hardening baseline, the fapolicyd allowlist and
the signing chain. Each row is a threat, the asset it puts at risk, the control
that exists **today** (with the file that implements it), what is left over, and
the residual severity.

| ID | STRIDE | Threat | Asset at risk | Existing control | Residual risk | Severity |
|---|---|---|---|---|---|---|
| S1 | Spoofing | T6 push feed poisoning: a forged `POST /ingest/t6-neighbours` injects neighbours that make a rogue device look approved (or makes a real host disappear) | The whole asset view - every consumer trusts it | Source allowlist + ±60 s `X-T6-Timestamp` + HMAC-SHA256 over the raw body (`asset-discovery/api.py`, `require_signed_t6_push`; allowlist and key name in `config/t6_inputs.yaml`) | The allowlist is two static addresses and the HMAC key is shared with T6: a compromised T6 host can still forge a well-formed push; there is no per-message nonce | Medium |
| S2 | Spoofing | MAC/IP impersonation: an attacker copies the MAC of a declared host so the scanner marks it `approved` | Accuracy of the CMDB and every decision taken from it | Declared `mac` baseline plus `allowed_ports` comparison, so a copied MAC still has to match the port profile (`asset-discovery/cmdb.py`, `status_for`) | ARP spoofing wins the neighbour table for the observation window; the drift signal arrives only after the fact | Medium |
| T1 | Tampering | CMDB tampering: someone edits `inventory.json` to legitimise an unapproved host, either in Git or on the box | The declared truth (CM-8) | Two-approval PRs, `CODEOWNERS`, contract validation in CI (`inventory.json`, `.github/workflows/ci.yml`, `CODEOWNERS`), `register.sh` prints the diff instead of writing silently, and deployment is one-way (`docs/deploy.md`) | Anyone with write access plus a second reviewer can change declared state, and a local edit on the box survives until the next `rsync --delete`; out-of-band additions to the same subnet show up as `rogue`, not as a policy violation | High |
| T2 | Tampering | Baseline drift: sshd settings, sysctls or fapolicyd rules are edited on the box between runs | Hardening posture (CM-6) | Reproducible baseline (`hardening/playbooks/cis_levels.yml`), daily audit with per-check evidence (`hardening/audit/cis_audit.py`), fapolicyd ruleset in Git (`app-control/fapolicyd/30-team2.rules`) | The audit is run by hand, not by a timer, so drift is detected when someone looks; root on the box can also stop fapolicyd | Medium |
| R1 | Repudiation | Shared-credential non-repudiation: an action performed with `T3_TOKEN`/`T9_TOKEN`/`T6_TOKEN` cannot be tied to a person or team member | Auditability of access (AU-10) | Per-consumer tokens, tailnet-only binding, independent `T6_HMAC_KEY` plus timestamp for ingest, secrets outside Git in `/etc/t2/t2.env` (mode 600) (`asset-discovery/api.py`, `.env.example`), risk recorded in `docs/interface-agreement.md` section 7 | Bearer tokens are copyable and shared inside a team; log records show "a token was used", not "who used it" | Medium |
| R2 | Repudiation | Artifact signing: one key-based cosign key is shared by the team and key-based mode has no transparency-log timestamp | Provenance of released artifacts (CM-14) | Private key `0600` in `/root/.cosign` (`container-security/cosign/sign_and_verify.sh`), public key distributed to T4/T9, signatures verified before publish, keyless mode documented | Whoever holds the private key can sign anything and claim it came from CI; Rekor is disabled in key-based mode, so there is no third-party timestamp | Medium |
| I1 | Information disclosure | Tailnet-only exposure: the feed enumerates every host, MAC, owner, zone and open port, and the tailnet is the only perimeter | Full estate inventory | Bearer auth on `/api/v1/assets`, `/health` reveals counts only, service bound to the tailnet (`asset-discovery/api.py`; `docs/deploy.md`) | A compromised consumer device that holds a token reads the whole estate; tailnet ACLs are managed outside this repository, so a mistake there is invisible to us | High |
| I2 | Information disclosure | Cleartext collection: asset data and bearer tokens cross the network over plain HTTP | Credentials and asset data | WireGuard encryption and peer authentication of the tailnet; the LAN endpoint exists for the lab only | There is no TLS at the application layer: any proxy or port-forward that exposes 8002 leaks tokens in clear | Medium |
| D1 | Denial of service | Feed saturation: an authorised but slow or flooding consumer starves the single uvicorn worker, so T3/T9 see a stale feed | Availability of the feed (SLA in `docs/interface-agreement.md`) | In-memory store, read-only endpoints, uvicorn worker restart via systemd, freshness is visible (`feed_age_seconds`) | No rate limiting and no per-consumer quota; a polling loop faster than the contract's 20 s is not rejected | Medium |
| D2 | Denial of service | fapolicyd warm-up window: between `systemctl restart fapolicyd` and "Starting to listen for events" the policy is not enforced, and a payload dropped in `/tmp` can execute | The execution allowlist (CM-7(5)) | `setup.sh` polls the journal for up to 30 s and then proves enforcement with a real `/tmp` execution that must fail (`app-control/fapolicyd/setup.sh`, `self_test`) | The window itself still exists on every restart or crash-loop; the self-test proves the state afterwards, not during | Medium |
| D3 | Denial of service | Rogue device hiding: a device that never answers ARP/ICMP, or sits on a segment the scanner does not observe, is never seen - it is reported `missing` (declared) or not at all, never `rogue` | Completeness of discovery (CM-8) | T6 push and SNMP fallback as the primary feed (`config/t6_inputs.yaml`, `source: MOCK/LIVE`), own scan as fallback, full sweep every 60 s, `missing` surfaced as `ALERT: true` | A silent, statically addressed device outside the swept subnets is invisible; absence of evidence is not evidence of absence, and the report cannot say "no other device exists" | High |
| E1 | Elevation of privilege | Allowlist bypass: execution from a directory the deny rules do not cover (`/var/spool`, `/run`, `/srv`, `/opt` writes) or via an interpreter that loads attacker-controlled code | Integrity of the box | fapolicyd trust database plus explicit denies for `/tmp`, `/var/tmp`, `/dev/shm`, `/home` before the final allow (`app-control/fapolicyd/30-team2.rules`) | The deny list is enumerative: only four directories are covered, and a trusted interpreter (python, sh) can still run arbitrary code from a data file | Medium |
| E2 | Elevation of privilege | Unsigned image bypass: without a cluster, the Kyverno policy is never enforced, so an image pushed with stolen registry credentials runs unverified | Supply chain (CM-14) | CI gate verifies the signature before publish (`container-security/cosign/sign_and_verify.sh`), policy delivered and YAML-checked (`container-security/admission-policies/verify-signed-images.yaml`) | No admission controller exists in the lab: a human or a pipeline that skips the CI step can still deploy an unsigned image | Medium |
| E3 | Elevation of privilege | Container escape: the LXC is privileged, so a compromise of a root process inside it is close to host root | The Proxmox host and every neighbour container | Minimal services and packages, execution allowlist, no interactive password logins (`cis_levels.yml`, `30-team2.rules`) | Accepted lab constraint: the container shares the host kernel and has broad capabilities; host-level hardening is out of scope for T2 | High |

## Top 3 risks

1. **D3 - rogue device hiding (High).** The subsystem can prove that a *declared*
   host is missing, but it cannot prove that no undeclared host exists. A device
   that stays silent, or lives on a segment we do not sweep, is invisible. The
   mitigation is process, not code: T6 owns the authoritative neighbour feed and
   must keep every zone in `config/t6_inputs.yaml` covered, and the report must
   state the observed subnets so nobody reads `0 rogue` as "clean".
2. **T1 - CMDB tampering (High).** The declared inventory is the definition of
   "approved", so changing it is the shortest path to legitimising a rogue host.
   Git review and CI validation raise the cost, but the residual risk is a
   legitimate-looking pull request that adds an attacker-controlled entry. Every
   addition should carry an owner, a zone and a ticket; `register.sh` prints the
   diff so the reviewer sees exactly the new host.
3. **D2 - fapolicyd warm-up window (Medium).** Enforcement starts a moment after
   the service reports healthy, and every restart reopens the window. `setup.sh`
   closes the loop afterwards with a real `/tmp` self-test, and the runbook should
   treat "restart fapolicyd" as a change that needs the self-test to pass before
   the box is considered compliant.

Related: the tailnet as the only perimeter (I1) is a close fourth - a single
consumer device with a token sees the whole estate - and it is accepted only
because the tailnet is the project's transport and its ACLs are managed centrally.
