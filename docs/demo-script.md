# Team 2 — Live Demo Script (Part B, 8 minutes)

**Purpose:** prove five controls work under observation, with no static screenshots.
**Host:** t2-accm = 192.168.100.175 (LAN) · 100.112.45.85 (tailnet) · service `t2-assets` on port 8002.

---

## 0. Pre-flight (do at T-30 minutes, then again at T-5)

```bash
ssh -i ~/.ssh/t2-ACCM root@192.168.100.175

systemctl is-active t2-assets            # expect: active
systemctl is-active fapolicyd            # expect: inactive  (we start it during the demo)
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8002/health   # expect 200
T3_TOKEN=$(grep '^T3_TOKEN=' /etc/t2/t2.env | cut -d= -f2)
curl -s -H "Authorization: Bearer $T3_TOKEN" http://127.0.0.1:8002/api/v1/assets | jq '.assets|length'   # expect 11
python3 /opt/t2/hardening/audit/cis_audit.py --print | grep -iE 'pass|fail|exception|compliance'
# expect the first line: pass 9 / fail 0 / exception 3 of 12 checks; compliance 100.0%
ls /root/cis_report-baseline.json                                        # expect the 55.6% baseline file
```

Open three terminals so nothing is typed live under pressure:

| Terminal | Purpose |
|---|---|
| 1 | The demo commands |
| 2 | `journalctl -u fapolicyd -f` (watch enforcement start) |
| 3 | `journalctl -u t2-assets -f` (proves the API is serving during the whole demo) |

Have `team2-tokens.txt` open locally. **Never** show the token on screen — pass it as an env var.

---

## 1. Timing budget

| Time | Segment | Deliverable proven |
|---|---|---|
| 0:00–0:30 | Service is real | CM-8 |
| 0:30–1:30 | CIS before/after | CM-6 |
| 1:30–3:00 | Rogue device detected | CM-8 |
| 3:00–4:30 | Untrusted binary blocked | CM-7(5) |
| 4:30–5:30 | Artifact signature | CM-14 |
| 5:30–6:30 | Partner consumes the API | interop |
| 6:30–7:30 | Change control | CM-3 |
| 7:30–8:00 | Close | — |

---

## 2. Step 1 — the service is real (30 s)

```bash
systemctl is-enabled t2-assets && systemctl is-active t2-assets
curl -s http://127.0.0.1:8002/health | jq
```

Expected:
```json
{"status":"ok","source":"MOCK","feed_age_seconds":null,"assets":11}
```

Say: *"This is a systemd unit with Restart=always, serving 11 declared hosts on 8002. `/health` is deliberately public so partners can check liveness without a credential; everything with data behind it requires a token."*

If it fails: `systemctl restart t2-assets && sleep 3` then retry. If still down, `journalctl -u t2-assets -n 30` and move to segment 2 — the demo continues.

---

## 3. Step 2 — CIS hardening, with the before/after (60 s)

```bash
echo "BASELINE (before remediation):"
jq '.summary' /root/cis_report-baseline.json
echo "CURRENT (after remediation):"
python3 /opt/t2/hardening/audit/cis_audit.py --print | grep -iE 'pass|fail|exception|compliance'
```

Expected — `jq '.summary'` prints pretty JSON, and the audit prints a text summary, not JSON:
```
{
  "total": 12,
  "pass": 5,
  "fail": 4,
  "exception": 3,
  "compliance_pct": 55.6
}
report written to /opt/t2/reports/cis_report.json
pass 9 / fail 0 / exception 3 of 12 checks; compliance 100.0%
... (9 pass lines elided)
[exception] password-quality               CIS 5.3.1 / IA-5(1)        password quality requires minlen >= 12
[exception] auditd                         CIS 4.1.1 / AU-2           auditd is installed and enabled
[exception] kernel-sysctls                 CIS 1.6.1 / CM-6           kernel.* hardening sysctls are set
exceptions: password-quality, auditd, kernel-sysctls
```

Say: *"Four checks failed at baseline. The Ansible playbook fixed all four: password authentication off, X11 forwarding off and MaxAuthTries 4, core dumps disabled, IPv6 disabled. The three remaining items are reported as exceptions, not passes — pwquality is not installed, auditd and kernel sysctls cannot be owned from inside a container."*

Then one line of proof that it is enforced, not just reported:
```bash
ssh-keygen -lf /dev/null >/dev/null 2>&1; grep -E 'PasswordAuthentication|MaxAuthTries|X11Forwarding' /etc/ssh/sshd_config.d/10-cadt.conf
```

If the baseline file is missing: say the baseline was 55.6% with those four failures and show `git show af6823f -- reports/cis_report.json | head -20`. Do not skip the before/after — it is the strongest moment in the demo.

---

## 4. Step 3 — rogue device detected in under 60 seconds (90 s)

Deterministic method — inject an undeclared neighbour, which is exactly what an attacker plugging in a device produces:

```bash
# 1. a device appears that is not in the CMDB
ip neigh add 192.168.100.250 lladdr 02:00:00:00:00:99 dev eth0 nud reachable
ip neigh show 192.168.100.250

# 2. the scanner sees it on the next pass
cd /opt/t2/asset-discovery
../.venv/bin/python scanner.py --once --subnet 192.168.100.0/24 | tee /tmp/demo-scan.json
grep -m1 'ALERT":true' /tmp/demo-scan.json | jq

# 3. that line is now evidence
cat /opt/t2/evidence/detect.log | tail -2

# 4. clean up
ip neigh del 192.168.100.250 dev eth0
```

Expected rogue line:
```json
{"ts":"...","ALERT":true,"ip":"192.168.100.250","mac":"02:00:00:00:00:99","status":"rogue","observed":true,"latency_ms":1.8}
```

Say: *"1.8 milliseconds, against a 60-second requirement. It is a rogue because the MAC is not in the declared inventory — the CMDB is the allowlist, not a passive spreadsheet."*

Fallback: if `ip neigh add` is rejected, scan the live LAN instead (`--subnet 192.168.100.0/24` still flags undeclared hosts) and quote the `.14` and `.1` results already in `evidence/detect-01.log`.

Do **not** claim the scan found hosts in `10.10.x` — T6's zones are not reachable yet, and the dossier says so.

---

## 5. Step 4 — untrusted binary blocked (90 s)

```bash
# 1. start enforcement (it is off by default so it cannot break other work)
bash /opt/t2/app-control/fapolicyd/setup.sh 2>&1 | tail -12

# 2. wait until the daemon says it is listening — DO NOT attack before this line
journalctl -u fapolicyd -n 20 --no-pager | grep -m1 'Starting to listen for events'
```

Only after that line appears, attack:

```bash
printf '#!/bin/sh\necho PWNED\n' > /tmp/payload.sh && chmod +x /tmp/payload.sh
/tmp/payload.sh ; echo "exit=$?"
```

Expected:
```
bash: /tmp/payload.sh: /bin/sh: bad interpreter: Operation not permitted
exit=126
```

Then show the counter moved:
```bash
fapolicyd-cli --check-status | grep -E 'Permissive|Denied'
# Permissive: false
# Denied accesses: 3
```

Say: *"Execution from `/tmp`, `/var/tmp`, `/dev/shm` and `/home` is denied; everything else is allowed. Note there is a warm-up window of roughly four seconds after start before enforcement holds — on a production host the service starts at boot, long before anyone logs in."*

If enforcement does not hold: check `journalctl -u fapolicyd -n 30`. Known causes are a stale trust database (`fapolicyd-cli --update`) or the rule file extension (must be `*.rules`). If it still fails, show `app-control/fapolicyd/30-team2.rules` and the denial record already captured in `evidence/fapolicyd-denial.log`, and say the live attempt is being deferred to the recorded run.

**Leave enforcement running only if the demo is over.** At the end of the session: `bash /opt/t2/app-control/fapolicyd/setup.sh --disable`.

---

## 6. Step 5 — artifact signature (60 s)

```bash
cd /opt/t2
bash container-security/cosign/sign_and_verify.sh selftest
```

Expected tail:
```
Verified OK
[t2-cosign] self-test: PASS - signature verified
[t2-cosign] self-test: PASS - tampered file rejected
[t2-cosign] SELFTEST: PASS
```

Say: *"Sign, verify, then tamper with one byte and verification fails. The key is pinned to cosign 2.6.6 because 3.x removed `--output-signature`; we sign offline with `--tlog-upload=false` and verify with `--insecure-ignore-tlog`, which is a documented tradeoff — it accepts a valid signature without proof of log inclusion, so in CI both flags come off. The admission policy that enforces this at cluster ingress is in `container-security/admission-policies/`, and where no cluster is available the same check runs as a CI gate."*

If cosign is missing: `command -v cosign` and fall back to showing `reports/cosign.pub` plus the selftest transcript in `evidence/`.

---

## 7. Step 6 — a partner consumes the API (60 s)

```bash
T3_TOKEN=$(grep '^T3_TOKEN=' /etc/t2/t2.env | cut -d= -f2)

# without a token
curl -s -o /dev/null -w 'no token: %{http_code}\n' http://127.0.0.1:8002/api/v1/assets

# with T3's token
curl -s -H "Authorization: Bearer $T3_TOKEN" http://127.0.0.1:8002/api/v1/assets \
  | jq '{count:(.assets|length), first:.assets[0]}'
```

Expected:
```
no token: 401
{ "count": 11, "first": { "hostname":"portal","ip":"10.10.10.10","zone":"dmz","owner":"T4","status":"approved","observed":false, ... } }
```

Say: *"T3 pulls this to drive their vulnerability scanning. Read the two fields honestly: `status: approved` with `observed: false` means declared in the CMDB but not yet seen — because T6's zones are not reachable from here yet. When their feed lands, `observed` flips and `mac`, `os` and `cis_compliance` fill in. Fields are versioned; the contract is `contracts/assets.schema.json`."*

Then the ingest gate, which is the security story:
```bash
curl -s -o /dev/null -w 'unsigned ingest: %{http_code}\n' -X POST \
  -H 'Content-Type: application/json' -H 'X-T6-Timestamp: 1' \
  --data '{"neighbours":[]}' http://127.0.0.1:8002/ingest/t6-neighbours
# expect 403 (source not allowlisted) or 409/401
```

---

## 8. Step 7 — change control (60 s)

```bash
cd /opt/t2 && git log --oneline | head -8    # on the laptop/repo, not the box
```

Then show the pull request in the browser with two approvals and a green CI run.

Say: *"Every change in this project went through a pull request with two approvals and passing checks: yamllint, compileall, contract validation and pytest. Direct pushes to main are blocked. The deploy procedure and the exact rsync excludes are in `docs/deploy.md` — including why secrets live at `/etc/t2/t2.env` and outside the deploy target."*

If the repository has not been pushed yet, say so plainly: *"The commits are local; the push and branch protection are the remaining step."* Do not imply a PR exists if it does not.

---

## 9. Step 8 — close (30 s)

> *"Five controls, five proofs: a declared inventory served over an authenticated API, a CIS baseline taken from 55.6 percent to 100 percent with three disclosed exceptions, allowlisting that refuses execution from writable paths, signatures that reject tampering, and change control that never bypasses review. Nothing here is a screenshot."*

Then stop talking.

---

## 10. Q&A — prepared answers

**"What happens when Team 6's feed dies?"**
`/health` exposes `feed_age_seconds`. Past 90 seconds the scanner marks the feed stale, falls back, and raises an alert; the API keeps serving the last known state. We would rather serve stale-but-labelled data than fail closed and block T3.

**"Show me a CIS check you fail."**
Three are exceptions, not passes: pwquality is not installed, auditd and kernel `*` sysctls are host-global and cannot be owned inside an LXC. They are in `docs/exceptions-register.md` and section 9 of the dossier. A team reporting 12 of 12 in a container is reporting something untrue.

**"Why does Team 2 hold an SSH key to everything?"**
We do not, any more. Our only host is `t2-accm`; T6's zone hosts are accessed through their jump host under the arrangement in `docs/interface-agreement.md`. Inside our own team the shared administrative key is a known weakness: it breaks per-user attribution. It is tailnet-only reachable, and it is rotated at project close. That is why the posture is documented as an accepted risk rather than presented as a control.

**"Why should we trust your inventory?"**
You should not trust it — you should check it. Transmit an HMAC-signed body with a timestamp inside ±60 seconds from an allowlisted source or the ingest returns 401 or 409. The declared side lives in Git, so every change is a reviewable diff.

**"Why is the container privileged?"**
Allowlisting needs `fanotify` to intercept execution, and an unprivileged LXC refuses it with `EPERM` — measured, not assumed. The tradeoff is confined to the allowlisting host; the API host would be unprivileged if the two roles were split.

**"What would you do differently with more time?"**
Split the allowlisting role onto its own unprivileged-adjacent host, drive `cis_report.json` into the API as `cis_compliance` so T3 sees drift inline, and add a per-zone probe so MAC discovery survives a T6 feed outage.

---

## 11. Emergency modes

| Failure | Response |
|---|---|
| Box unreachable | Show the committed evidence: `reports/cis_report.json`, `evidence/detect-01.log`, `evidence/fapolicyd-denial.log`, `evidence/cosign-selftest.log`. State that the live run is recorded in the dossier. |
| API down | `systemctl restart t2-assets`, then `journalctl -u t2-assets -n 40`. Demo the contract file and the recorded payload while it restarts. |
| fapolicyd will not enforce | Show the ruleset and the captured denial; do not debug live for more than 60 seconds. |
| `ip neigh add` refused | Scan the live LAN and use the recorded rogue lines. |
| A board member asks for something you have not built | Say "we did not implement that" and name the closest control you did. Never improvise a claim. |

---

## 12. After the defense

```bash
bash /opt/t2/app-control/fapolicyd/setup.sh --disable   # leave the box quiet
rm -f /tmp/payload.sh /tmp/demo-scan.json
ip neigh del 192.168.100.250 dev eth0 2>/dev/null
passwd -l root && sed -i '/t2-ACCM/d' /root/.ssh/authorized_keys   # revoke the shared key
```

Then rotate the SSH key on the laptop and tell the four teammates it is retired.
