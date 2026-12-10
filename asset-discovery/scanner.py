#!/usr/bin/env python3
"""Team 2 asset scanner: observe the network, reconcile, emit detection events.

MOCK mode reads the kernel neighbour table of this host (``ip neigh``); LIVE
mode first pings the configured subnets so the kernel resolves neighbours, then
reads the same table.  ``--subnet`` overrides the observed target in both modes
(in MOCK it filters the neighbour table, so the Docker lab on
``config.lab_subnet`` can be used as a rogue-device playground).

Every pass measures ``latency_ms`` from the start of the pass to the moment the
event is emitted, prints one JSON line per event on stdout for T7, and appends
the same line to ``evidence/detect.log``.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Iterable

import yaml

import cmdb

ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = ROOT / "config" / "t6_inputs.yaml"
INVENTORY_PATH = ROOT / "inventory.json"
EVIDENCE_PATH = ROOT / "evidence" / "detect.log"

log = logging.getLogger("t2.scanner")


def load_config(path: str | Path = CONFIG_PATH) -> dict[str, Any]:
    """Read ``config/t6_inputs.yaml``."""
    with open(path, encoding="utf-8") as handle:
        return yaml.safe_load(handle) or {}


def target_subnets(config: dict[str, Any]) -> list[str]:
    """Return the CIDRs this pass should trust: the lab in MOCK, T6's zones in LIVE."""
    if str(config.get("source", "MOCK")).upper() == "LIVE":
        return [str(cidr) for cidr in config.get("subnets") or []]
    lab = config.get("lab_subnet")
    return [str(lab)] if lab else []


def parse_neighbour_table(text: str) -> cmdb.Observed:
    """Parse ``ip neigh show`` output into an observation mapping keyed by IPv4.

    Lines without a resolved ``lladdr`` (FAILED, INCOMPLETE) or with fields this
    parser does not know are skipped rather than raising, so a different ``ip``
    version cannot take the scanner down.
    """
    observed: cmdb.Observed = {}
    for line in text.splitlines():
        fields = line.split()
        if not fields:
            continue
        try:
            address = ipaddress.ip_address(fields[0])
        except ValueError:
            continue
        if address.version != 4 or "lladdr" not in fields:
            continue
        index = fields.index("lladdr")
        if index + 1 >= len(fields):
            continue
        observed[str(address)] = {
            "ip": str(address),
            "mac": fields[index + 1].lower(),
            "interface": fields[fields.index("dev") + 1] if "dev" in fields else None,
            "last_seen": cmdb.now_iso(),
        }
    return observed


def read_neighbour_table() -> cmdb.Observed:
    """Return the kernel neighbour table, or an empty mapping if it is unavailable."""
    try:
        result = subprocess.run(
            ["ip", "neigh", "show"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        log.warning("neighbour table unavailable: %s", exc)
        return {}

    if result.returncode != 0:
        log.warning("`ip neigh show` exited %s: %s", result.returncode, result.stderr.strip())
        return {}
    return parse_neighbour_table(result.stdout)


def sweep_subnet(cidr: str, *, timeout_s: float = 1.0) -> None:
    """Ping every host in ``cidr`` once so the kernel resolves its neighbours."""

    def probe(host: str) -> None:
        try:
            subprocess.run(
                ["ping", "-c", "1", "-W", str(max(1, int(timeout_s))), host],
                capture_output=True,
                text=True,
                timeout=timeout_s + 2,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            # A missing ping binary or a dead host is not a scanner failure.
            return

    network = ipaddress.ip_network(cidr, strict=False)
    if network.num_addresses > 4096:
        log.warning("%s is too large to sweep, reading the neighbour table only", cidr)
        return
    hosts = [str(host) for host in network.hosts()]
    with ThreadPoolExecutor(max_workers=64) as pool:
        list(pool.map(probe, hosts))


def filter_by_subnets(observed: cmdb.Observed, subnets: Iterable[str]) -> cmdb.Observed:
    """Keep only observations inside ``subnets``; an empty list keeps everything."""
    networks = [ipaddress.ip_network(cidr, strict=False) for cidr in subnets]
    if not networks:
        return dict(observed)

    kept: cmdb.Observed = {}
    for ip, observation in observed.items():
        address = ipaddress.ip_address(ip)
        if any(address in network for network in networks):
            kept[ip] = observation
    return kept


def reconcile_pass(
    declared: cmdb.Declared,
    observed: cmdb.Observed,
    *,
    pass_start: float | None = None,
) -> list[dict[str, Any]]:
    """Reconcile one pass and stamp every event with ``latency_ms`` and ``ALERT``.

    ``latency_ms`` is measured from the start of the pass to this call, i.e. the
    detection latency the plan commits to, and ``ALERT`` is true for anything
    the declared state does not explain.
    """
    start = time.monotonic() if pass_start is None else pass_start
    latency_ms = round((time.monotonic() - start) * 1000, 1)

    events = cmdb.reconcile(declared, observed)
    for event in events:
        event["latency_ms"] = latency_ms
        event["ALERT"] = event["status"] != cmdb.APPROVED
    return events


def emit(events: Iterable[dict[str, Any]], evidence_path: str | Path = EVIDENCE_PATH) -> int:
    """Print one JSON line per event and append the same line to the evidence log."""
    path = Path(evidence_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    written = 0
    with path.open("a", encoding="utf-8") as log_file:
        for event in events:
            line = json.dumps(
                {
                    "ts": event["ts"],
                    "ALERT": event["ALERT"],
                    "ip": event["ip"],
                    "mac": event["mac"],
                    "status": event["status"],
                    "observed": event["observed"],
                    "latency_ms": event["latency_ms"],
                },
                separators=(",", ":"),
            )
            print(line, flush=True)
            log_file.write(line + "\n")
            written += 1
    return written


def run_pass(
    config: dict[str, Any],
    declared: cmdb.Declared,
    subnets: list[str],
    *,
    evidence_path: str | Path = EVIDENCE_PATH,
) -> list[dict[str, Any]]:
    """Observe one pass, reconcile it and emit the events."""
    pass_start = time.monotonic()
    if str(config.get("source", "MOCK")).upper() == "LIVE":
        for cidr in subnets:
            sweep_subnet(cidr)

    observed = filter_by_subnets(read_neighbour_table(), subnets)
    events = reconcile_pass(declared, observed, pass_start=pass_start)
    emit(events, evidence_path)
    return events


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point: one pass with ``--once``, otherwise poll."""
    parser = argparse.ArgumentParser(description="Team 2 asset scanner")
    parser.add_argument("--once", action="store_true", help="run one pass and exit")
    parser.add_argument("--subnet", help="IPv4 CIDR to observe instead of the configured target")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")

    config = load_config()
    declared = cmdb.load(INVENTORY_PATH)
    subnets = [args.subnet] if args.subnet else target_subnets(config)
    for cidr in subnets:
        try:
            ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            parser.error(f"not a valid CIDR: {cidr}")
    poll_interval_s = float(config.get("poll_interval_s") or 20)

    while True:
        run_pass(config, declared, subnets)
        if args.once:
            return 0
        time.sleep(poll_interval_s)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:
        # A consumer that closed the pipe (``scanner.py --once | head``) is not a failure.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(0)
