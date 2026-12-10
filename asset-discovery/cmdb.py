"""Declared-versus-observed reconciliation for the Team 2 CMDB.

``load`` reads the declared inventory (``inventory.json``, owned by Git) and
``reconcile`` compares it with one observation pass.  Both are pure functions:
``reconcile`` performs no network calls and no disk access, so the same logic
serves the scanner and the API and can be unit-tested in isolation.
"""

from __future__ import annotations

import datetime as _dt
import ipaddress
import json
from pathlib import Path
from typing import Any

APPROVED = "approved"
ROGUE = "rogue"
MISSING = "missing"
DRIFTED = "drifted"

Declared = dict[str, dict[str, Any]]
Observed = dict[str, dict[str, Any]]


def now_iso() -> str:
    """Return the current UTC time as ``YYYY-MM-DDTHH:MM:SSZ``."""
    stamp = _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0)
    return stamp.isoformat().replace("+00:00", "Z")


def load(path: str | Path) -> Declared:
    """Read a declared inventory file and index its hosts by IP address.

    Every host keeps the fields the contract needs (``hostname``, ``owner``,
    ``zone``) plus ``allowed_ports`` and the optional baseline ``mac`` that
    drift detection compares against.
    """
    with open(path, encoding="utf-8") as handle:
        document = json.load(handle)

    declared: Declared = {}
    for host in document.get("hosts", []):
        ip = host["ip"]
        declared[ip] = {
            "hostname": host.get("hostname", ip),
            "ip": ip,
            "mac": host.get("mac"),
            "owner": host.get("owner", "unknown"),
            "zone": host.get("zone"),
            "allowed_ports": [int(port) for port in host.get("allowed_ports") or []],
        }
    return declared


def unexpected_ports(observed_ports: Any, allowed_ports: Any) -> list[int]:
    """Return the observed ports that the declared baseline does not allow."""
    allowed = {int(port) for port in allowed_ports or []}
    extra = []
    for port in observed_ports or []:
        try:
            number = int(port)
        except (TypeError, ValueError):
            continue
        if number not in allowed:
            extra.append(number)
    return sorted(extra)


def status_for(
    ip: str,
    observed: dict[str, Any] | None,
    declared: Declared | None = None,
    *,
    observation_ran: bool = True,
) -> str:
    """Classify one IP against the declared inventory.

    ``observed`` is the observation for ``ip`` (``None`` when the pass did not
    see it) and ``declared`` is the mapping returned by :func:`load`.  Callers
    only ask about IPs that are declared or observed:

    * declared, no observation has run yet -> ``approved`` (never seen is not missing)
    * seen but not declared -> ``rogue``
    * declared, observation has run, not seen -> ``missing``
    * seen, declared, but with a different MAC or an extra open port -> ``drifted``
    * otherwise -> ``approved``
    """
    record = (declared or {}).get(ip)
    if observed is None:
        return MISSING if observation_ran else APPROVED
    if record is None:
        return ROGUE

    baseline_mac = str(record.get("mac") or "").lower()
    seen_mac = str(observed.get("mac") or "").lower()
    if baseline_mac and seen_mac and baseline_mac != seen_mac:
        return DRIFTED
    if unexpected_ports(observed.get("ports"), record.get("allowed_ports")):
        return DRIFTED
    return APPROVED


def _sort_key(ip: str) -> tuple[int, Any]:
    try:
        return (4, ipaddress.IPv4Address(ip))
    except ValueError:
        return (6, ip)


def reconcile(
    declared: Declared,
    observed: Observed,
    *,
    ts: str | None = None,
) -> list[dict[str, Any]]:
    """Compare one observation pass with the declared inventory.

    Returns one event per IP in ``declared | observed``, ordered by address.
    Each event carries ``ts``, ``ip``, ``hostname``, ``mac``, ``owner``,
    ``zone``, ``status``, ``observed`` and ``unexpected_ports``.

    ``observed`` is true only for the hosts this pass saw.  ``missing`` therefore
    needs an observation to have run: with an empty ``observed`` mapping every
    declared host is still ``approved`` and flagged ``observed: false``.
    """
    stamp = ts or now_iso()
    observation_ran = bool(observed)
    events: list[dict[str, Any]] = []

    for ip in sorted(set(declared) | set(observed), key=_sort_key):
        record = declared.get(ip) or {}
        observation = observed.get(ip)
        events.append(
            {
                "ts": stamp,
                "ip": ip,
                "hostname": record.get("hostname")
                or (observation or {}).get("hostname")
                or ip,
                "mac": (observation or {}).get("mac") or record.get("mac"),
                "owner": record.get("owner") or "unassigned",
                "zone": record.get("zone"),
                "status": status_for(
                    ip, observation, declared, observation_ran=observation_ran
                ),
                "observed": observation is not None,
                "unexpected_ports": unexpected_ports(
                    (observation or {}).get("ports"), record.get("allowed_ports")
                ),
            }
        )

    return events
