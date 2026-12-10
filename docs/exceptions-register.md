# Team 2 — Exceptions Register

Each row is a check or setting that is reported as an exception or an accepted
deviation rather than a pass. The audit's per-check status is the evidence of
record (`reports/cis_report.json`); this register carries the reason and the
compensating control behind it. Section 9 of `docs/Technical_Implementation_Dossier.md`
holds the same entries alongside the residual risks.

| ID | Control | Item | Justification | Compensating control | Owner |
|---|---|---|---|---|---|
| EX-1 | CIS 5.3.1 / IA-5(1) | pwquality package absent | `libpam-pwquality` and `pwquality.conf` are absent on Debian 13.6, so the minimum-length password-quality check has nothing to measure; the audit reports `exception`, not a false pass | SSH password authentication is disabled (`PasswordAuthentication no`), so password complexity is not the only barrier to remote access; the missing package stays visible in every audit run | Member 2 (hardening) |
| EX-2 | CIS 4.1.1 / AU-2 | auditd is host-global in LXC | The container shares the host kernel's audit subsystem (`systemd-detect-virt --container`: `lxc`); `auditd` cannot own a private audit buffer, so a `pass` would measure the hypervisor | The Proxmox host runs auditd and forwards journald to T7; the audit reports `exception` with `audit subsystem is host-global in LXC` | Member 2 (hardening) |
| EX-3 | CIS 1.6.1 / CM-6 | `kernel.*` sysctls not namespaced | `kernel.kptr_restrict`, `kernel.dmesg_restrict` and `kernel.yama.ptrace_scope` are not namespaced, so a container cannot set them for itself and a `pass` would only measure whatever the host already set | The Proxmox host owns the values; the audit reports `exception` with `kernel.* sysctls are not namespaced` rather than masking the gap | Member 2 (hardening) |
| EX-4 | CIS 5.1.6 / AC-6 | `PermitRootLogin prohibit-password` rather than `no` | The baseline keeps root key-based login because the deployment rsync and the shared administrative key depend on it; `no` would break the deploy path mid-project. The audit scores `no` or `prohibit-password` as a pass and the difference is disclosed here | Root login is key-only and tailnet-reachable; the shared key is rotated and removed at project close (section 12 of the demo script) | Member 2 (hardening) |
| EX-5 | CIS 4.1.1 / CM-7(5) | fapolicyd deny records unavailable in the journal | `deny_audit` writes the deny record to the kernel audit subsystem, which is host-global in an LXC, so no journal line is produced inside the container | Denials are proven by daemon counters (`fapolicyd-cli --check-status`: `Permissive: false`, `Denied accesses` incremented) and by the reproducible `Operation not permitted` / exit 126 of the `/tmp` payload, captured in `evidence/fapolicyd-denial.log`; on a VM/KVM host the audit record appears normally | Member 3 (app control) |
| EX-6 | CM-14 | Offline cosign verification with `--insecure-ignore-tlog` | Signing runs offline with cosign pinned to 2.6.6 (`--tlog-upload=false`), so verification accepts a valid key signature without proof of Rekor inclusion and must pass `--insecure-ignore-tlog`; the selftest log carries cosign's own warning about it | Private key is 0600 and never committed; the public key goes to T4/T9; CI verifies before publish with both flags off; the tradeoff is stated in the demo script and in section 9 of the dossier (`evidence/cosign-selftest.log`) | Member 4 (container security) |

This register is updated whenever a check is reported as an exception rather than a pass.
