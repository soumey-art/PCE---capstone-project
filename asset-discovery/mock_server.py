"""Mock asset feed for partner teams integrating against contract v1.

Serves the same three routes as :mod:`api` from a fixed five-asset dataset
(three approved hosts, one drifted host with an unexpected port, one rogue
device) so T3, T6 and T9 can build and test before the lab feed is live.

Run it with ``python mock_server.py`` or ``uvicorn mock_server:app --port 8002``.
"""

from __future__ import annotations

import uvicorn

import api
import cmdb

MOCK_DECLARED: cmdb.Declared = {
    "10.10.10.10": {
        "hostname": "portal",
        "ip": "10.10.10.10",
        "mac": "02:42:0a:0a:0a:0a",
        "owner": "T4",
        "zone": "dmz",
        "allowed_ports": [443],
    },
    "10.10.20.10": {
        "hostname": "api",
        "ip": "10.10.20.10",
        "mac": "02:42:0a:0a:14:0a",
        "owner": "T4",
        "zone": "core",
        "allowed_ports": [8443],
    },
    "10.10.20.12": {
        "hostname": "idp-db",
        "ip": "10.10.20.12",
        "mac": "02:42:0a:0a:14:0c",
        "owner": "T1",
        "zone": "core",
        "allowed_ports": [5432],
    },
    "10.10.30.11": {
        "hostname": "ledger",
        "ip": "10.10.30.11",
        "mac": "02:42:0a:0a:1e:0b",
        "owner": "T5",
        "zone": "enclave",
        "allowed_ports": [8443],
    },
}

MOCK_OBSERVED: cmdb.Observed = {
    "10.10.10.10": {
        "ip": "10.10.10.10",
        "mac": "02:42:0a:0a:0a:0a",
        "interface": "eth0",
        "last_seen": "2026-12-10T08:00:00Z",
        "os": "debian-13",
        "cis_compliance": 0.92,
        "ports": [443],
    },
    "10.10.20.10": {
        "ip": "10.10.20.10",
        "mac": "02:42:0a:0a:14:0a",
        "interface": "eth0",
        "last_seen": "2026-12-10T08:00:00Z",
        "os": "debian-13",
        "cis_compliance": 0.88,
        "ports": [8443],
    },
    "10.10.20.12": {
        "ip": "10.10.20.12",
        "mac": "02:42:0a:0a:14:0c",
        "interface": "eth0",
        "last_seen": "2026-12-10T08:00:00Z",
        "os": "debian-13",
        "cis_compliance": None,
        "ports": [5432],
    },
    "10.10.30.11": {
        "ip": "10.10.30.11",
        "mac": "02:42:0a:0a:1e:0b",
        "interface": "eth0",
        "last_seen": "2026-12-10T08:00:00Z",
        "os": "debian-13",
        "cis_compliance": 0.75,
        "ports": [8443, 22],
    },
    "10.10.50.23": {
        "ip": "10.10.50.23",
        "mac": "02:42:0a:0a:32:17",
        "interface": "eth0",
        "last_seen": "2026-12-10T08:00:00Z",
        "os": None,
        "cis_compliance": None,
        "ports": [22, 3389],
    },
}


def mock_store() -> api.AssetStore:
    """Build the store that backs the mock app: four declared hosts, one rogue."""
    store = api.AssetStore(MOCK_DECLARED, source="mock")
    store.record_pass(MOCK_OBSERVED)
    return store


app = api.create_app(store=mock_store())


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8002)
