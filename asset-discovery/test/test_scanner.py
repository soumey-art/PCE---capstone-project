"""Tests for reconciliation, detection latency and the contract API (no network)."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from pathlib import Path

import jsonschema
import pytest
from fastapi.testclient import TestClient

import api
import cmdb
import scanner

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = json.loads((ROOT / "contracts" / "assets.schema.json").read_text(encoding="utf-8"))
INVENTORY = ROOT / "inventory.json"

T6_SOURCE = ("100.80.119.74", 40000)
ROGUE_IP = "10.10.50.99"
DECLARED_IP = "10.10.20.10"


def observation(ip: str, mac: str = "02:42:0a:0a:14:0a") -> dict:
    """One observed neighbour, shaped like a scanner or T6 observation."""
    return {"ip": ip, "mac": mac, "interface": "eth0", "last_seen": cmdb.now_iso()}


@pytest.fixture()
def declared() -> cmdb.Declared:
    """The declared CMDB as committed in inventory.json."""
    return cmdb.load(INVENTORY)


@pytest.fixture()
def store(declared: cmdb.Declared) -> api.AssetStore:
    """A store holding the declared inventory plus one approved and one rogue host."""
    asset_store = api.AssetStore(declared, source="mock")
    asset_store.record_pass(
        {
            DECLARED_IP: observation(DECLARED_IP),
            ROGUE_IP: observation(ROGUE_IP, mac="02:42:0a:0a:32:63"),
        }
    )
    return asset_store


def test_undeclared_ip_is_rogue(declared: cmdb.Declared) -> None:
    """A neighbour nobody declared is reported as rogue."""
    events = {event["ip"]: event for event in cmdb.reconcile(declared, {ROGUE_IP: observation(ROGUE_IP)})}

    assert events[ROGUE_IP]["status"] == cmdb.ROGUE
    assert events[ROGUE_IP]["owner"] == "unassigned"


def test_declared_ip_raises_no_rogue_event(declared: cmdb.Declared) -> None:
    """A declared neighbour that is seen is approved and nothing is flagged rogue."""
    events = cmdb.reconcile(declared, {DECLARED_IP: observation(DECLARED_IP)})

    assert {event["ip"]: event for event in events}[DECLARED_IP]["status"] == cmdb.APPROVED
    assert [event for event in events if event["status"] == cmdb.ROGUE] == []


def test_declared_but_absent_is_missing(declared: cmdb.Declared) -> None:
    """A declared host that did not answer a pass that saw other hosts is missing."""
    events = {event["ip"]: event for event in cmdb.reconcile(declared, {ROGUE_IP: observation(ROGUE_IP)})}

    assert events["10.10.30.10"]["status"] == cmdb.MISSING
    assert events["10.10.30.10"]["observed"] is False


def test_declared_host_is_not_missing_before_first_observation(declared: cmdb.Declared) -> None:
    """A declared host with an empty observed store is approved and unobserved, not missing."""
    events = {event["ip"]: event for event in cmdb.reconcile(declared, {})}

    assert events["10.10.30.10"]["status"] == cmdb.APPROVED
    assert events["10.10.30.10"]["observed"] is False


def test_drifted_host_reports_unexpected_port(declared: cmdb.Declared) -> None:
    """A declared host with a port outside ``allowed_ports`` is drifted."""
    seen = dict(observation("10.10.30.11"), ports=[8443, 22])
    events = {event["ip"]: event for event in cmdb.reconcile(declared, {"10.10.30.11": seen})}

    assert events["10.10.30.11"]["status"] == cmdb.DRIFTED
    assert events["10.10.30.11"]["unexpected_ports"] == [22]


def test_scanner_stamps_non_negative_latency(declared: cmdb.Declared) -> None:
    """Every scanner event carries the measured detection latency in milliseconds."""
    events = scanner.reconcile_pass(declared, {ROGUE_IP: observation(ROGUE_IP)})
    rogue = [event for event in events if event["ip"] == ROGUE_IP][0]

    assert isinstance(rogue["latency_ms"], (int, float))
    assert rogue["latency_ms"] >= 0
    assert rogue["ALERT"] is True


def test_assets_endpoint_matches_contract(store: api.AssetStore, monkeypatch: pytest.MonkeyPatch) -> None:
    """``GET /api/v1/assets`` answers 200 with a payload that validates against schema v1."""
    for name in api.TOKEN_ENV_NAMES:
        monkeypatch.delenv(name, raising=False)
    client = TestClient(api.create_app(store=store), client=T6_SOURCE)

    response = client.get("/api/v1/assets")

    assert response.status_code == 200
    payload = response.json()
    jsonschema.validate(payload, SCHEMA)
    statuses = {asset["ip"]: asset["status"] for asset in payload["assets"]}
    observed = {asset["ip"]: asset["observed"] for asset in payload["assets"]}
    assert statuses[ROGUE_IP] == cmdb.ROGUE
    assert statuses[DECLARED_IP] == cmdb.APPROVED
    assert observed[ROGUE_IP] is True
    assert observed[DECLARED_IP] is True


def _ingest_body() -> bytes:
    return json.dumps(
        {
            "neighbours": [
                {
                    "ip": ROGUE_IP,
                    "mac": "02:42:0a:0a:32:63",
                    "interface": "eth0",
                    "last_seen": cmdb.now_iso(),
                }
            ]
        }
    ).encode("utf-8")


def test_ingest_rejects_bad_signature(store: api.AssetStore, monkeypatch: pytest.MonkeyPatch) -> None:
    """A wrong HMAC is rejected with 401 and nothing is stored."""
    monkeypatch.setenv("T6_HMAC_KEY", "unit-test-key")
    client = TestClient(api.create_app(store=store), client=T6_SOURCE)
    headers = {
        "Content-Type": "application/json",
        "X-T6-Timestamp": str(int(time.time())),
        "X-T6-Signature": "0" * 64,
    }
    before = dict(store.observed)

    response = client.post("/ingest/t6-neighbours", content=_ingest_body(), headers=headers)

    assert response.status_code == 401
    assert store.observed == before
    assert store.feed()["source"] == "mock"


def test_ingest_accepts_good_signature(store: api.AssetStore, monkeypatch: pytest.MonkeyPatch) -> None:
    """A correctly signed push is accepted and lands in the store."""
    monkeypatch.setenv("T6_HMAC_KEY", "unit-test-key")
    client = TestClient(api.create_app(store=store), client=T6_SOURCE)
    body = _ingest_body()
    headers = {
        "Content-Type": "application/json",
        "X-T6-Timestamp": str(int(time.time())),
        "X-T6-Signature": hmac.new(b"unit-test-key", body, hashlib.sha256).hexdigest(),
    }

    response = client.post("/ingest/t6-neighbours", content=body, headers=headers)

    assert response.status_code == 200
    assert response.json() == {"accepted": 1}
    assert store.feed()["source"] == "t6_push"
