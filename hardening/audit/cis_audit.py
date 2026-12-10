#!/usr/bin/env python3
"""CIS Debian 13 subset audit for the Team 2 configuration box (``t2-ACCM``).

Twelve checks from the CIS Debian Linux 13 Benchmark, each mapped to a NIST
SP 800-53 control, are evaluated on the host this script runs on.  Only the
standard library is used so the audit runs on a freshly built box with no pip
packages, and a check never aborts the report: a missing file or a missing
binary becomes an ``exception`` entry carrying the error text, and exceptions
are removed from the compliance denominator.

``t2-ACCM`` is a privileged LXC, so two checks can only ever be ``exception``
there: the audit subsystem is host-global, and ``kernel.*`` sysctls are not
namespaced for containers.  Both report that reason instead of pretending to
measure a namespace they cannot see.

Usage::

    python3 hardening/audit/cis_audit.py --print
    python3 hardening/audit/cis_audit.py --hostname t2-ACCM \
        --output reports/cis_report.json \
        --post http://127.0.0.1:8002 --api-key "$T9_TOKEN"
"""

from __future__ import annotations

import argparse
import datetime as _dt
import functools
import json
import os
import shutil
import socket
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUTPUT = ROOT / "reports" / "cis_report.json"
BENCHMARK = "CIS Debian Linux 13 Benchmark (subset)"
API_PATH = "/api/v1/cis-report"

PASS = "pass"
FAIL = "fail"
EXCEPTION = "exception"
STATUSES = (PASS, FAIL, EXCEPTION)

SSHD_MAIN = Path("/etc/ssh/sshd_config")
SSHD_DROPIN_DIR = Path("/etc/ssh/sshd_config.d")
PASSWORD_QUALITY = Path("/etc/security/pwquality.conf")
PASSWORD_QUALITY_DIR = Path("/etc/security/pwquality.conf.d")
LIMITS_FILES = (Path("/etc/security/limits.conf"),)
LIMITS_DIR = Path("/etc/security/limits.d")
COREDUMP_FILES = (Path("/etc/systemd/coredump.conf"),)
COREDUMP_DIR = Path("/etc/systemd/coredump.conf.d")
CORE_PATTERN = Path("/proc/sys/kernel/core_pattern")
IPV6_ALL = Path("/proc/sys/net/ipv6/conf/all/disable_ipv6")

MIN_PW_LENGTH = 12
MAX_AUTH_TRIES = 4

# Services CIS asks for and this box does not need: they are disabled if present.
RISKY_UNITS = (
    "rpcbind.service",
    "rpcbind.socket",
    "nis.service",
    "telnet.socket",
    "avahi-daemon.service",
    "avahi-daemon.socket",
    "cups.service",
    "cups.socket",
)


def run_command(args: list[str], *, timeout: int = 15) -> subprocess.CompletedProcess[str]:
    """Run ``args`` and return the result; raises ``OSError`` when the binary is absent."""
    return subprocess.run(
        args, capture_output=True, text=True, timeout=timeout, check=False
    )


def one_line(text: str) -> str:
    """Collapse whitespace so every evidence string stays on one report line."""
    return " ".join(str(text).split())


def read_text(path: Path) -> str:
    """Read ``path`` as text, replacing undecodable bytes instead of raising."""
    return path.read_text(encoding="utf-8", errors="replace")


def read_proc(path: Path) -> str:
    """Read a one-value ``/proc`` or ``/sys`` file and strip its newline."""
    return read_text(path).strip()


@functools.lru_cache(maxsize=1)
def container_kind() -> str:
    """Return the container type reported by systemd-detect-virt, or ``none``.

    ``systemd-detect-virt --container`` exits 1 when the host is not a
    container, so the exit code is ignored and the printed word is used.
    """
    try:
        result = run_command(["systemd-detect-virt", "--container"], timeout=5)
    except OSError as exc:
        raise RuntimeError(f"systemd-detect-virt unavailable: {exc}") from exc
    return (result.stdout or "").strip().lower() or "none"


def in_container() -> bool:
    """True when this process runs inside a container such as the t2-ACCM LXC."""
    return container_kind() != "none"


def sshd_files() -> list[Path]:
    """sshd configuration files in the order sshd reads them.

    Drop-ins are read before the main file, which mirrors the ``Include
    /etc/ssh/sshd_config.d/*.conf`` line at the top of Debian's sshd_config.
    """
    files: list[Path] = []
    if SSHD_DROPIN_DIR.is_dir():
        files.extend(sorted(SSHD_DROPIN_DIR.glob("*.conf")))
    if SSHD_MAIN.is_file():
        files.append(SSHD_MAIN)
    if not files:
        raise FileNotFoundError("no sshd configuration in /etc/ssh")
    return files


def sshd_settings() -> dict[str, tuple[str, str]]:
    """Map each sshd keyword to ``(value, origin_file)`` using first-match-wins.

    OpenSSH keeps the first value it reads for a keyword, so the ordered file
    list from :func:`sshd_files` is scanned and earlier values are never
    overwritten.  A ``Match`` block ends the global scope of its file, so
    keywords after it are skipped rather than attributed to all connections.
    """
    settings: dict[str, tuple[str, str]] = {}
    for path in sshd_files():
        for raw in read_text(path).splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            keyword, separator, value = line.partition(" ")
            if not separator:
                keyword, separator, value = line.partition("=")
            name = keyword.strip().lower()
            if name == "match":
                break
            if not separator:
                continue
            value = value.split("#", 1)[0].strip()
            settings.setdefault(name, (value, str(path)))
    return settings


def sshd_value(
    settings: dict[str, tuple[str, str]], keyword: str, default: str
) -> tuple[str, str]:
    """Return ``(value, origin)`` for ``keyword``, falling back to the sshd default."""
    return settings.get(keyword.lower(), (default, "sshd built-in default"))


def check_ssh_password_authentication() -> tuple[str, str]:
    """CIS 5.1.4: interactive password logins must be off."""
    value, origin = sshd_value(sshd_settings(), "passwordauthentication", "yes")
    if value.lower() == "no":
        return PASS, f"PasswordAuthentication no ({origin})"
    return FAIL, f"PasswordAuthentication {value} ({origin}); expected no"


def check_ssh_permit_root_login() -> tuple[str, str]:
    """CIS 5.1.6: root must not log in with a password."""
    value, origin = sshd_value(sshd_settings(), "permitrootlogin", "prohibit-password")
    if value.lower() in {"no", "prohibit-password"}:
        return PASS, f"PermitRootLogin {value} ({origin})"
    return FAIL, f"PermitRootLogin {value} ({origin}); expected no or prohibit-password"


def check_ssh_x11_and_auth_tries() -> tuple[str, str]:
    """CIS 5.1.3 and 5.1.7: no X11 forwarding and at most four auth tries."""
    settings = sshd_settings()
    x11, x11_origin = sshd_value(settings, "x11forwarding", "yes")
    tries_text, tries_origin = sshd_value(settings, "maxauthtries", "6")
    evidence = (
        f"X11Forwarding {x11} ({x11_origin}); MaxAuthTries {tries_text} ({tries_origin})"
    )

    problems: list[str] = []
    if x11.lower() != "no":
        problems.append("X11Forwarding is not no")
    try:
        tries = int(tries_text)
    except ValueError:
        problems.append(f"MaxAuthTries is not a number ({tries_text})")
    else:
        if tries > MAX_AUTH_TRIES:
            problems.append(f"MaxAuthTries {tries} > {MAX_AUTH_TRIES}")
    if problems:
        return FAIL, f"{evidence}; " + "; ".join(problems)
    return PASS, evidence


def check_ssh_permit_empty_passwords() -> tuple[str, str]:
    """CIS 5.1.5: empty passwords must not be accepted, and Protocol stays 2."""
    settings = sshd_settings()
    value, origin = sshd_value(settings, "permitemptypasswords", "no")
    protocol, protocol_origin = sshd_value(settings, "protocol", "2")
    evidence = (
        f"PermitEmptyPasswords {value} ({origin}); Protocol {protocol} ({protocol_origin})"
    )
    if value.lower() != "no":
        return FAIL, f"{evidence}; empty passwords are accepted"
    if protocol != "2":
        return FAIL, f"{evidence}; expected Protocol 2"
    return PASS, evidence


def limits_disable_core() -> tuple[bool, str]:
    """True when a limits file sets a hard zero core limit."""
    paths = list(LIMITS_FILES)
    if LIMITS_DIR.is_dir():
        paths.extend(sorted(LIMITS_DIR.glob("*.conf")))
    for path in paths:
        if not path.is_file():
            continue
        for raw in read_text(path).splitlines():
            fields = raw.split("#", 1)[0].split()
            if len(fields) >= 4 and fields[0] == "*" and fields[1] == "hard":
                if fields[2] == "core" and fields[3] == "0":
                    return True, f"'* hard core 0' in {path}"
    return False, "no '* hard core 0' in limits.conf or limits.d"


def coredump_disable_config() -> tuple[bool, str]:
    """True when systemd-coredump is configured not to store cores."""
    paths = list(COREDUMP_FILES)
    if COREDUMP_DIR.is_dir():
        paths.extend(sorted(COREDUMP_DIR.glob("*.conf")))
    values: dict[str, str] = {}
    for path in paths:
        if not path.is_file():
            continue
        for raw in read_text(path).splitlines():
            line = raw.split("#", 1)[0].strip()
            if "=" not in line:
                continue
            key, _, value = line.partition("=")
            values[key.strip()] = value.strip()
    if values.get("Storage") == "none":
        return True, "systemd-coredump Storage=none"
    if values.get("ProcessSizeMax") == "0":
        return True, "systemd-coredump ProcessSizeMax=0"
    return False, "systemd-coredump is not configured to drop cores"


def check_core_dumps() -> tuple[str, str]:
    """CIS 1.5.1: core dumps must not be written to disk."""
    limits_off, limits_evidence = limits_disable_core()
    coredump_off, coredump_evidence = coredump_disable_config()
    pattern = read_proc(CORE_PATTERN)
    pattern_evidence = f"kernel.core_pattern={pattern}"

    if limits_off:
        return PASS, f"{limits_evidence}; {pattern_evidence}"
    if coredump_off:
        return PASS, f"{coredump_evidence}; {pattern_evidence}"
    if pattern == "/dev/null":
        return PASS, f"core dumps discarded to /dev/null; {limits_evidence}"
    return FAIL, (
        f"core dumps are kept: {limits_evidence}; {coredump_evidence}; "
        f"{pattern_evidence}"
    )


def check_password_quality() -> tuple[str, str]:
    """CIS 5.3.1: pwquality must require at least 12 characters."""
    paths: list[Path] = []
    if PASSWORD_QUALITY.is_file():
        paths.append(PASSWORD_QUALITY)
    if PASSWORD_QUALITY_DIR.is_dir():
        paths.extend(sorted(PASSWORD_QUALITY_DIR.glob("*.conf")))
    if not paths:
        raise FileNotFoundError(
            "no pwquality.conf; libpam-pwquality is not installed on this host"
        )

    minlen: int | None = None
    origin = ""
    for path in paths:
        for raw in read_text(path).splitlines():
            line = raw.split("#", 1)[0].strip()
            if "=" not in line:
                continue
            key, _, value = line.partition("=")
            if key.strip() != "minlen":
                continue
            try:
                minlen = int(value.strip())
            except ValueError:
                continue
            origin = str(path)
    if minlen is None:
        return FAIL, f"minlen is not set (pwquality default 8) in {paths[0]}"
    if minlen >= MIN_PW_LENGTH:
        return PASS, f"minlen = {minlen} ({origin})"
    return FAIL, f"minlen = {minlen} ({origin}); expected >= {MIN_PW_LENGTH}"


def file_mode(path: Path) -> int:
    """Return the permission bits of ``path`` without following surprises."""
    return path.stat().st_mode & 0o7777


def check_credential_file_permissions() -> tuple[str, str]:
    """CIS 6.1.2 and 6.1.3: /etc/passwd 0644 and /etc/shadow 0640 or stricter."""
    passwd = Path("/etc/passwd")
    shadow = Path("/etc/shadow")
    passwd_mode = file_mode(passwd)
    shadow_mode = file_mode(shadow)

    passwd_strict = passwd_mode & ~0o644 == 0
    shadow_strict = shadow_mode & ~0o640 == 0
    evidence = (
        f"/etc/passwd {oct(passwd_mode)[2:].zfill(4)}; "
        f"/etc/shadow {oct(shadow_mode)[2:].zfill(4)}"
    )
    if passwd.stat().st_uid != 0:
        return FAIL, f"{evidence}; /etc/passwd is not owned by root"
    if passwd_strict and shadow_strict:
        return PASS, evidence
    problems = []
    if not passwd_strict:
        problems.append("expected 0644 or stricter")
    if not shadow_strict:
        problems.append("expected 0640 or stricter")
    return FAIL, f"{evidence}; " + "; ".join(problems)


def world_writable_etc() -> list[str]:
    """Return world-writable regular files below /etc, using find when available."""
    try:
        result = run_command(
            ["find", "/etc", "-xdev", "-type", "f", "-perm", "-0002"], timeout=30
        )
    except OSError:
        return [
            str(path)
            for path in Path("/etc").rglob("*")
            if path.is_file() and path.stat().st_mode & 0o002
        ]
    return [line for line in result.stdout.splitlines() if line.strip()]


def check_etc_world_writable() -> tuple[str, str]:
    """CIS 6.1.4: no world-writable file may live in /etc."""
    offenders = world_writable_etc()
    if not offenders:
        return PASS, "no world-writable regular files under /etc"
    preview = ", ".join(offenders[:5])
    suffix = "" if len(offenders) <= 5 else f" (+{len(offenders) - 5} more)"
    return FAIL, f"{len(offenders)} world-writable file(s) in /etc: {preview}{suffix}"


def systemd_unit_state(unit: str) -> dict[str, str]:
    """Return ``is-enabled``/``is-active`` words for ``unit``; empty when unknown."""
    state: dict[str, str] = {}
    for verb in ("is-enabled", "is-active"):
        try:
            result = run_command(["systemctl", verb, unit], timeout=10)
        except OSError as exc:
            raise RuntimeError(f"systemctl unavailable: {exc}") from exc
        state[verb] = (result.stdout or result.stderr or "").strip()
    return state


def check_legacy_services() -> tuple[str, str]:
    """CIS 2.1.x: legacy and unused network services must not be enabled."""
    offenders: list[str] = []
    for unit in RISKY_UNITS:
        state = systemd_unit_state(unit)
        enabled = state.get("is-enabled") in {
            "enabled",
            "enabled-runtime",
            "static",
            "indirect",
        }
        active = state.get("is-active") == "active"
        if enabled or active:
            offenders.append(
                f"{unit} (enabled={state.get('is-enabled')}, active={state.get('is-active')})"
            )
    if not offenders:
        return PASS, f"none of {', '.join(RISKY_UNITS)} is enabled or active"
    return FAIL, "risky services present: " + "; ".join(offenders)


def check_auditd() -> tuple[str, str]:
    """CIS 4.1.1: auditd installed and enabled, except where it cannot be local.

    In a container the audit subsystem belongs to the host kernel, so a pass
    here would be measuring the hypervisor's policy, not this box's.
    """
    if in_container():
        return (
            EXCEPTION,
            f"audit subsystem is host-global in LXC "
            f"(systemd-detect-virt --container: {container_kind()})",
        )
    state = systemd_unit_state("auditd")
    auditctl = shutil.which("auditctl")
    evidence = f"systemctl is-enabled auditd: {state.get('is-enabled')}"
    if state.get("is-enabled") == "enabled" and auditctl:
        return PASS, f"{evidence}; {auditctl}"
    return FAIL, f"{evidence}; auditctl={auditctl or 'not installed'}"


def sysctl_value(key: str) -> str | None:
    """Read a ``/proc/sys`` value, returning ``None`` when the kernel has no such key."""
    relative = key.replace(".", "/")
    path = Path("/proc/sys") / relative
    if not path.is_file():
        return None
    return read_proc(path)


def check_kernel_sysctls() -> tuple[str, str]:
    """CIS 1.6.x: kptr_restrict, dmesg_restrict and yama ptrace_scope hardened.

    These keys are not namespaced for containers, so the audit refuses to score
    them inside the LXC and reports the host-global nature instead.
    """
    if in_container():
        return (
            EXCEPTION,
            f"kernel.* sysctls are not namespaced "
            f"(systemd-detect-virt --container: {container_kind()})",
        )
    expected = {
        "kernel.kptr_restrict": {"1", "2"},
        "kernel.dmesg_restrict": {"1"},
        "kernel.yama.ptrace_scope": {"1", "2", "3"},
    }
    seen: list[str] = []
    problems: list[str] = []
    for key, wanted in expected.items():
        value = sysctl_value(key)
        seen.append(f"{key}={value if value is not None else 'absent'}")
        if value is None:
            problems.append(f"{key} is not present in the kernel")
        elif value not in wanted:
            problems.append(f"{key}={value} not in {sorted(wanted)}")
    evidence = "; ".join(seen)
    if problems:
        return FAIL, f"{evidence}; " + "; ".join(problems)
    return PASS, evidence


def check_ipv6_policy() -> tuple[str, str]:
    """CIS 3.1.1: IPv6 is disabled by policy on this lab box."""
    value = read_proc(IPV6_ALL)
    if value == "1":
        return PASS, "net.ipv6.conf.all.disable_ipv6 = 1"
    return FAIL, f"net.ipv6.conf.all.disable_ipv6 = {value}; expected 1"


CheckFn = Callable[[], tuple[str, str]]

CHECKS: list[dict[str, Any]] = [
    {
        "id": "ssh-password-authentication",
        "title": "sshd PasswordAuthentication is disabled",
        "control": "5.1.4 / AC-17",
        "fn": check_ssh_password_authentication,
    },
    {
        "id": "ssh-permit-root-login",
        "title": "sshd PermitRootLogin is no or prohibit-password",
        "control": "5.1.6 / AC-6",
        "fn": check_ssh_permit_root_login,
    },
    {
        "id": "ssh-x11-and-maxauthtries",
        "title": "sshd X11Forwarding is no and MaxAuthTries <= 4",
        "control": "5.1.3 + 5.1.7 / CM-6",
        "fn": check_ssh_x11_and_auth_tries,
    },
    {
        "id": "ssh-permit-empty-passwords",
        "title": "sshd PermitEmptyPasswords is no and Protocol is 2",
        "control": "5.1.5 / IA-5",
        "fn": check_ssh_permit_empty_passwords,
    },
    {
        "id": "core-dumps",
        "title": "core dumps are disabled",
        "control": "1.5.1 / CM-6",
        "fn": check_core_dumps,
    },
    {
        "id": "password-quality",
        "title": "password quality requires minlen >= 12",
        "control": "5.3.1 / IA-5(1)",
        "fn": check_password_quality,
    },
    {
        "id": "credential-file-permissions",
        "title": "/etc/passwd is 0644 and /etc/shadow is 0640 or stricter",
        "control": "6.1.2 + 6.1.3 / AC-6",
        "fn": check_credential_file_permissions,
    },
    {
        "id": "etc-world-writable",
        "title": "no world-writable files in /etc",
        "control": "6.1.4 / CM-6",
        "fn": check_etc_world_writable,
    },
    {
        "id": "legacy-services",
        "title": "legacy and risky services are not enabled",
        "control": "2.1.1 / CM-7",
        "fn": check_legacy_services,
    },
    {
        "id": "auditd",
        "title": "auditd is installed and enabled",
        "control": "4.1.1 / AU-2",
        "fn": check_auditd,
    },
    {
        "id": "kernel-sysctls",
        "title": "kernel.* hardening sysctls are set",
        "control": "1.6.1 / CM-6",
        "fn": check_kernel_sysctls,
    },
    {
        "id": "ipv6-policy",
        "title": "IPv6 is disabled by policy",
        "control": "3.1.1 / CM-7",
        "fn": check_ipv6_policy,
    },
]


def run_checks(checks: list[dict[str, Any]] | None = None) -> list[dict[str, str]]:
    """Evaluate every check, turning any exception into an ``exception`` row."""
    results: list[dict[str, str]] = []
    for check in CHECKS if checks is None else checks:
        fn: CheckFn = check["fn"]
        try:
            status, evidence = fn()
            if status not in STATUSES:
                raise ValueError(f"check {check['id']} returned unknown status {status!r}")
        except Exception as exc:  # noqa: BLE001 - a broken check must not stop the report
            status = EXCEPTION
            evidence = f"{type(exc).__name__}: {exc}"
        results.append(
            {
                "id": check["id"],
                "title": check["title"],
                "control": check["control"],
                "status": status,
                "evidence": one_line(evidence),
            }
        )
    return results


def summarize(checks: list[dict[str, str]]) -> dict[str, Any]:
    """Count the statuses and compute compliance over the non-excepted checks."""
    total = len(checks)
    passed = sum(1 for check in checks if check["status"] == PASS)
    failed = sum(1 for check in checks if check["status"] == FAIL)
    excepted = sum(1 for check in checks if check["status"] == EXCEPTION)
    denominator = total - excepted
    compliance = round(passed / denominator * 100, 1) if denominator else 0
    return {
        "total": total,
        "pass": passed,
        "fail": failed,
        "exception": excepted,
        "compliance_pct": compliance,
    }


def utc_now() -> str:
    """Current UTC time as ``YYYY-MM-DDTHH:MM:SSZ``."""
    stamp = _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0)
    return stamp.isoformat().replace("+00:00", "Z")


def build_report(hostname: str) -> dict[str, Any]:
    """Run the checks and assemble the report document."""
    checks = run_checks()
    return {
        "hostname": hostname,
        "generated_at": utc_now(),
        "benchmark": BENCHMARK,
        "summary": summarize(checks),
        "checks": checks,
    }


def print_summary(report: dict[str, Any], *, stream: Any = sys.stdout) -> None:
    """Print the human-readable report: one line per check plus the headline."""
    summary = report["summary"]
    print(
        f"{report['benchmark']} on {report['hostname']} "
        f"at {report['generated_at']}",
        file=stream,
    )
    print(
        "pass {pass} / fail {fail} / exception {exception} of {total} checks; "
        "compliance {compliance_pct}%".format(**summary),
        file=stream,
    )
    print("", file=stream)
    for check in report["checks"]:
        print(
            f"[{check['status']:<9}] {check['id']:<30} "
            f"CIS {check['control']:<22} {check['title']}",
            file=stream,
        )
        print(f"            {check['evidence']}", file=stream)

    failing = [check for check in report["checks"] if check["status"] == FAIL]
    excepted = [check for check in report["checks"] if check["status"] == EXCEPTION]
    if failing:
        print("", file=stream)
        print("failing: " + ", ".join(check["id"] for check in failing), file=stream)
    if excepted:
        print("exceptions: " + ", ".join(check["id"] for check in excepted), file=stream)


def write_report(report: dict[str, Any], output: str | Path) -> Path:
    """Write the report as JSON, creating the parent directory if needed."""
    path = Path(output)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return path


def api_url(base: str) -> str:
    """Join the ``--post`` base URL with the T2 CIS report path."""
    trimmed = base.rstrip("/")
    if trimmed.endswith(API_PATH):
        return trimmed
    return trimmed + API_PATH


def post_report(report: dict[str, Any], base_url: str, api_key: str) -> int:
    """POST the report to the T2 API with a bearer token and return the HTTP status."""
    body = json.dumps(report).encode("utf-8")
    request = urllib.request.Request(
        api_url(base_url),
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
    )
    with urllib.request.urlopen(request, timeout=10) as response:  # noqa: S310 - operator URL
        return response.status


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point; returns the process exit code."""
    parser = argparse.ArgumentParser(
        description="CIS Debian 13 subset audit for t2-ACCM (stdlib only)"
    )
    parser.add_argument(
        "--hostname",
        default=socket.gethostname(),
        help="hostname recorded in the report (default: this host)",
    )
    parser.add_argument(
        "--output",
        default=str(DEFAULT_OUTPUT),
        help=f"JSON report path (default: {DEFAULT_OUTPUT})",
    )
    parser.add_argument(
        "--print",
        dest="print_summary",
        action="store_true",
        help="print the human-readable summary to stdout",
    )
    parser.add_argument(
        "--post",
        metavar="URL",
        help=f"POST the report to URL{API_PATH} with the --api-key bearer token",
    )
    parser.add_argument(
        "--api-key",
        metavar="TOKEN",
        default=os.environ.get("T2_API_KEY"),
        help="bearer token for --post (default: $T2_API_KEY)",
    )
    args = parser.parse_args(argv)

    if args.post and not args.api_key:
        parser.error("--post needs --api-key (or T2_API_KEY in the environment)")

    report = build_report(args.hostname)
    try:
        path = write_report(report, args.output)
    except OSError as exc:
        print(f"cannot write report to {args.output}: {exc}", file=sys.stderr)
        return 2

    if args.print_summary:
        print_summary(report)
        print("", file=sys.stderr)
        print(f"report written to {path}", file=sys.stderr)

    if args.post:
        try:
            status = post_report(report, args.post, args.api_key)
        except (urllib.error.URLError, OSError, ValueError) as exc:
            print(f"POST {api_url(args.post)} failed: {exc}", file=sys.stderr)
            return 1
        print(f"POST {api_url(args.post)} -> HTTP {status}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
