# Control mapping - Team 2 (asset, configuration and change management)

This table maps each control the subsystem claims to the artifact that
implements it, the file that proves it, the evidence the team will show, and the
test that gates it. Requirement text is a one-line paraphrase of the control's
intent, not the normative wording.

| Control | Requirement (one line) | Our artifact | File | Evidence | Graded test |
|---|---|---|---|---|---|
| CM-3 | Every change to the feed, the CMDB or the baseline is reviewed, tested and recorded | Git history + PR rule (2 approvals, no direct pushes) + `register.sh` (prints the diff to commit) + CI workflow | `.github/workflows/ci.yml`, `app-control/provisioning/register.sh`, `CODEOWNERS` | commit `982ec9b` and the PR log; the `inventory.json` diff `register.sh` prints | CI `lint` and `test` jobs green for every PR; `bash -n app-control/provisioning/register.sh` |
| CM-6 | Secure configuration settings are defined, applied and verified | Ansible baseline + `cis_audit.py` (12 CIS checks each mapped to a NIST control) | `hardening/playbooks/cis_levels.yml`, `hardening/roles/cis_ubuntu/tasks/main.yml`, `hardening/audit/cis_audit.py` | `reports/cis_report.json` (`summary.compliance_pct`, per-check evidence) | `ansible-playbook --syntax-check hardening/playbooks/cis_levels.yml`; `python3 hardening/audit/cis_audit.py --print` |
| CM-7(5) | Only trusted binaries may execute; payload directories are not executable | fapolicyd ruleset: deny `directory` execution in `/tmp`, `/var/tmp`, `/dev/shm`, `/home`, then allow | `app-control/fapolicyd/30-team2.rules`, `app-control/fapolicyd/setup.sh` | `fapolicyd-cli --check-status` counters (`Permissive: false`, `Denied accesses: N`) plus the reproduction: `bash /tmp/t2-payload.sh` -> `Operation not permitted`, exit 126 | `sudo app-control/fapolicyd/setup.sh` must print `RESULT: PASS` |
| CM-8 | The component inventory is accurate and drift is detected | `inventory.json` (declared) + scanner (observed) + reconciliation + API | `inventory.json`, `asset-discovery/cmdb.py`, `asset-discovery/scanner.py`, `asset-discovery/api.py` | `reports/assets-for-t3.json`, `evidence/detect.log` (`status` + `ALERT` per host) | pytest `test_undeclared_ip_is_rogue`, `test_declared_but_absent_is_missing`, `test_drifted_host_reports_unexpected_port`, `test_declared_host_is_not_missing_before_first_observation` |
| CM-14 | Only components signed by Team 2 are published and deployed | `sign_and_verify.sh` (keygen/sign/verify/selftest) + Kyverno policy `require-cosign-key-signature` | `container-security/cosign/sign_and_verify.sh`, `container-security/admission-policies/verify-signed-images.yaml`, `container-security/cosign/README.md` | `SELFTEST: PASS` (signed file verifies, one tampered byte rejected); `*.sig` next to the release tarball | `container-security/cosign/sign_and_verify.sh selftest`; YAML parse of the policy in CI |
| CIS 1.1 | Security updates are applied without waiting for an operator | role installs `unattended-upgrades` | `hardening/roles/cis_ubuntu/tasks/main.yml` (last task) | play recap `changed: 1` on first run; `dpkg -l unattended-upgrades` | `ansible-playbook -c local -i 'localhost,' --check hardening/playbooks/cis_levels.yml` |
| CIS 1.2 | The package baseline is minimal: no telnet or NIS client/server | role removes `telnet`, `telnetd`, `nis`, `yp-tools` when present | `hardening/roles/cis_ubuntu/tasks/main.yml` ("Remove legacy telnet and NIS packages") | play recap `removed` count; `dpkg -l | grep -E '^(ii)\s+(telnet|nis)'` empty | CIS 2.1 check in `cis_audit.py` reports `pass` |
| CIS 2.5 | Unnecessary network services are stopped, disabled and not reachable | role disables `rpcbind`, `nis`, `telnet`, `avahi-daemon`, `cups` (services and sockets) | `hardening/roles/cis_ubuntu/tasks/main.yml`, `hardening/audit/cis_audit.py` (`legacy-services`) | `cis_report.json` entry `legacy-services` with the unit state of every unit probed | `python3 hardening/audit/cis_audit.py --print` shows `legacy-services` `pass` |
| CIS 4.1 | The audit daemon is installed, enabled and records events | `cis_audit.py` `auditd` check; in this LXC it is a documented exception | `hardening/audit/cis_audit.py`, "Exceptions" below | `cis_report.json` entry `auditd` with `status: exception` and `audit subsystem is host-global in LXC` | `python3 hardening/audit/cis_audit.py --print` shows `exception`, never a false `pass` |
| ISO 27002 5.9 | Assets are inventoried with owner, zone and allowed services | `inventory.json` hosts, typed by `contracts/assets.schema.json` | `inventory.json`, `contracts/assets.schema.json`, `asset-discovery/cmdb.py` | `GET /api/v1/assets` payload; `reports/assets-for-t3.csv` | CI step "Validate inventory and a sample payload against the contract"; pytest `test_assets_endpoint_matches_contract` |
| ISO 27002 8.9 | Configuration is baselined, applied and monitored | Ansible baseline + daily audit + Git as the record | `hardening/playbooks/cis_levels.yml`, `hardening/audit/cis_audit.py`, `inventory.json` | `reports/cis_report.json` plus the commit that introduced each setting | `ansible-playbook --syntax-check` then `cis_audit.py --print` |
| CSA CCM CCC-01 | A documented change-management policy governs changes | README rules (no direct pushes, 2 approvals, passing CI) + `CODEOWNERS` | `README.md` ("Rules"), `CODEOWNERS` | branch protection settings; PR approvals | PR gate: CI must pass before merge |
| CSA CCM CCC-02 | Changes are tested before they are deployed | CI lint + test jobs, pytest suite, YAML/JSON syntax gates, `register.sh` validation | `.github/workflows/ci.yml`, `asset-discovery/test/test_scanner.py` | CI run log for the commit | `pytest asset-discovery -q` (9 tests) green in CI |
| CSA CCM CCC-03 | The configuration baseline is monitored for drift | `cis_audit.py` (configuration drift) and scanner reconciliation (asset drift) | `hardening/audit/cis_audit.py`, `asset-discovery/scanner.py`, `asset-discovery/cmdb.py` | `reports/cis_report.json` (per-check status) and `evidence/detect.log` (`ALERT: true` for drift/rogue/missing) | pytest scanner suite + `cis_audit.py --print` |

## Exceptions

Three CIS items are deliberately **not** scored on `t2-ACCM`, and the audit says
so instead of pretending to pass them:

* **auditd (CIS 4.1).** Audit is a host-global subsystem in an LXC: the container
  shares the host kernel's audit buffer, and `auditd` inside the container either
  cannot start or audits the wrong namespace. `cis_audit.py` reports
  `exception` with `audit subsystem is host-global in LXC`. The host's auditd and
  journald forwarding to T7 are the compensating control.
* **`kernel.*` sysctls (CIS 1.6).** `kernel.kptr_restrict`, `kernel.dmesg_restrict`
  and `kernel.yama.ptrace_scope` are not namespaced, so a container cannot set
  them for itself and a "pass" would only measure whatever the hypervisor
  already set. Reported as `exception` with
  `kernel.* sysctls are not namespaced`.
* **fapolicyd deny records.** `deny_audit` writes to the kernel audit
  subsystem, which is host-global in an LXC. Denials are therefore proven via
  daemon counters and the reproducible EPERM rather than a journal line. On a
  VM/KVM host the audit record would appear normally.
* **GRUB and AIDE.** There is no bootloader inside the container (GRUB belongs to
  the Proxmox host and its configuration is out of the container's trust
  boundary), and an AIDE database inside an immutable-ish container mostly
  measures our own deployments. Compensating controls: Git history for
  `/etc`-style configuration changes (`cis_levels.yml`, `inventory.json`),
  cosign signatures for released artifacts, and the fapolicyd trust database for
  what may execute.

## Scope

**In scope:** SSH/password/session baseline, core dumps, service and package
minimisation, file permissions in `/etc`, IPv6 policy, patch automation, the
execution allowlist, the declared-versus-observed CMDB, the read-only asset API
and its contract, artifact signing and the admission policy that would enforce
it, and the documentation of all of the above.

**Out of scope:** the Proxmox host and its bootloader, host-level auditd
configuration (owned by T7), network segmentation and firewall rules (T6), the
identity provider (T1), the application layer of the portal and banking services,
and the Kubernetes cluster itself - there is none, so the Kyverno policy is
delivered and syntax-checked but not applied. The optional upload path
`POST /api/v1/cis-report` used by `cis_audit.py --post` is not served by the API
in this release; `reports/cis_report.json` is the evidence of record.

## Negative evidence

This report deliberately includes checks that **fail** and checks that are
**excepted**. A CIS report that is 100% green on first run would mean the audit
is not measuring anything: `cis_audit.py` never special-cases a check to make the
number look better, each check runs a real command or reads a real file, and an
error is recorded as `exception` with the error text rather than dropped. The
current `reports/cis_report.json` therefore contains `fail` entries (for example
IPv6 policy before the baseline is applied, or services that are still enabled)
and `exception` entries (pwquality when `libpam-pwquality` is absent, auditd and
kernel sysctls inside the container). Those lines are the finding; the
`compliance_pct` is computed over `pass + fail` only, so exceptions cannot hide a
gap.
