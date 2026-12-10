"""Read-only asset feed for T3, T6 and T9 (contract v1).

Three routes:

* ``GET /health``               liveness plus feed freshness
* ``GET /api/v1/assets``        the contract payload in ``contracts/assets.schema.json``
* ``POST /ingest/t6-neighbours`` T6 neighbour push, HMAC signed

The observed state is held in memory only: it is rebuilt by one scanner pass or
by one T6 push, while the declared state lives in Git (``inventory.json``).
``GET /health`` is open so uptime checks and container probes need no secret.
``GET /api/v1/assets`` requires a bearer token from
``T3_TOKEN``/``T9_TOKEN``/``T6_TOKEN``; with none of those set the API runs
unauthenticated and logs a warning.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import time
from pathlib import Path
from typing import Any

import jsonschema
import yaml
from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from pydantic import BaseModel, Field

import cmdb

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "contracts" / "assets.schema.json"
CONFIG_PATH = ROOT / "config" / "t6_inputs.yaml"
INVENTORY_PATH = ROOT / "inventory.json"

FEED_SOURCES = ("t6_push", "snmp_fallback", "own_scan", "mock")
TIMESTAMP_WINDOW_S = 60
TOKEN_ENV_NAMES = ("T3_TOKEN", "T9_TOKEN", "T6_TOKEN")

log = logging.getLogger("t2.assets")
_warned: set[str] = set()


def warn_once(topic: str, message: str) -> None:
    """Log ``message`` the first time ``topic`` is seen, to keep the noise down."""
    if topic in _warned:
        return
    _warned.add(topic)
    log.warning(message)


class AssetStore:
    """In-memory observation buffer shared by the ingest route and scanner passes."""

    def __init__(self, declared: cmdb.Declared, *, source: str = "mock") -> None:
        self.declared = declared
        self.source = source if source in FEED_SOURCES else "mock"
        self.observed: cmdb.Observed = {}
        self.generated_at = cmdb.now_iso()
        self._feed_ts: float | None = None

    def record_pass(self, observed: cmdb.Observed, *, source: str | None = None) -> None:
        """Apply the observations of one scanner pass."""
        self.observed.update(observed)
        self._touch(source)

    def record_ingest(self, neighbours: list[dict[str, Any]]) -> int:
        """Apply one T6 neighbour push and return how many entries were stored."""
        accepted = 0
        for neighbour in neighbours:
            ip = str(neighbour["ip"])
            self.observed[ip] = {
                "ip": ip,
                "mac": neighbour.get("mac") or None,
                "interface": neighbour.get("interface"),
                "last_seen": neighbour.get("last_seen") or cmdb.now_iso(),
            }
            accepted += 1
        self._touch("t6_push")
        return accepted

    def feed_age_seconds(self) -> int | None:
        """Seconds since the last observation landed, or ``None`` before the first one."""
        if self._feed_ts is None:
            return None
        return int(time.time() - self._feed_ts)

    def assets(self) -> list[dict[str, Any]]:
        """Current asset view: one contract entry per declared or observed host."""
        assets: list[dict[str, Any]] = []
        for event in cmdb.reconcile(self.declared, self.observed):
            observation = self.observed.get(event["ip"]) or {}
            asset: dict[str, Any] = {
                "hostname": event["hostname"],
                "ip": event["ip"],
                "mac": event["mac"],
                "owner": event["owner"],
                "os": observation.get("os"),
                "status": event["status"],
                # ``observed`` is false for a declared host no pass has seen yet.
                "observed": event["observed"],
                # A declared-but-unseen host reports the last time the store changed.
                "last_seen": observation.get("last_seen") or self.generated_at,
                "cis_compliance": observation.get("cis_compliance"),
                "unexpected_ports": event["unexpected_ports"],
            }
            if event["zone"]:
                asset["zone"] = event["zone"]
            assets.append(asset)
        return assets

    def feed(self) -> dict[str, Any]:
        """The ``GET /api/v1/assets`` payload."""
        return {
            "version": "v1",
            "generated_at": self.generated_at,
            "feed_age_seconds": self.feed_age_seconds(),
            "source": self.source,
            "assets": self.assets(),
        }

    def _touch(self, source: str | None) -> None:
        if source in FEED_SOURCES:
            self.source = source
        self.generated_at = cmdb.now_iso()
        self._feed_ts = time.time()


class Neighbour(BaseModel):
    """One entry of a T6 neighbour push."""

    ip: str
    mac: str | None = None
    interface: str | None = None
    last_seen: str | None = None


class NeighbourFeed(BaseModel):
    """Body of ``POST /ingest/t6-neighbours``."""

    neighbours: list[Neighbour] = Field(default_factory=list)


def load_config(path: str | Path = CONFIG_PATH) -> dict[str, Any]:
    """Read ``config/t6_inputs.yaml``."""
    with open(path, encoding="utf-8") as handle:
        return yaml.safe_load(handle) or {}


def load_schema(path: str | Path = SCHEMA_PATH) -> dict[str, Any]:
    """Read the published contract schema."""
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def feed_source(config: dict[str, Any]) -> str:
    """Map the ``MOCK|LIVE`` switch to the contract's ``source`` enum."""
    return "own_scan" if str(config.get("source", "MOCK")).upper() == "LIVE" else "mock"


def configured_tokens() -> list[str]:
    """Consumer tokens present in the environment, in ``TOKEN_ENV_NAMES`` order."""
    return [os.environ[name] for name in TOKEN_ENV_NAMES if os.environ.get(name)]


async def require_token(authorization: str | None = Header(default=None)) -> None:
    """Bearer-token gate for ``GET /api/v1/assets``.

    Without consumer tokens in the environment the API stays open for the lab
    and the mock server; that dev mode is logged as a warning.
    """
    tokens = configured_tokens()
    if not tokens:
        warn_once(
            "dev-mode",
            "No consumer tokens set ({}); read endpoints are unauthenticated".format(
                "/".join(TOKEN_ENV_NAMES)
            ),
        )
        return

    scheme, _, supplied = (authorization or "").partition(" ")
    supplied = supplied.strip()
    if scheme.lower() != "bearer" or not supplied:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="missing bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if not any(hmac.compare_digest(supplied, token) for token in tokens):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid token",
            headers={"WWW-Authenticate": "Bearer"},
        )


def require_known_source(request: Request, config: dict[str, Any]) -> None:
    """Reject ingest callers that are not on the T6 allowlist."""
    allowed = [str(source) for source in config.get("allowed_ingest_sources") or []]
    client_host = request.client.host if request.client else ""
    if client_host not in allowed:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"source {client_host} is not on the ingest allowlist",
        )


def require_fresh_timestamp(stamp: str | None) -> None:
    """Reject a push whose ``X-T6-Timestamp`` is missing or older than the window."""
    try:
        seen_at = int(float(str(stamp)))
    except (TypeError, ValueError):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="missing or unparsable X-T6-Timestamp",
        )
    if abs(time.time() - seen_at) > TIMESTAMP_WINDOW_S:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"X-T6-Timestamp outside the {TIMESTAMP_WINDOW_S}s window",
        )


def require_signature(body: bytes, signature: str | None, key_env: str) -> None:
    """Verify the HMAC-SHA256 hex digest of the raw body, unless no key is configured."""
    key = os.environ.get(key_env, "")
    if not key:
        warn_once("hmac", f"{key_env} is unset; accepting unsigned T6 ingest")
        return
    expected = hmac.new(key.encode("utf-8"), body, hashlib.sha256).hexdigest()
    if not signature or not hmac.compare_digest(expected, signature.strip().lower()):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="bad X-T6-Signature",
        )


async def require_signed_t6_push(
    request: Request,
    x_t6_timestamp: str | None = Header(default=None, alias="X-T6-Timestamp"),
    x_t6_signature: str | None = Header(default=None, alias="X-T6-Signature"),
) -> None:
    """Gate every T6 push, in the order a caller sees it.

    Source allowlist (403), timestamp window (409), HMAC over the raw body
    (401).  It runs as a route dependency, so the checks complete before the
    body is trusted enough to be validated as a neighbour feed.
    """
    settings = request.app.state.config
    require_known_source(request, settings)
    require_fresh_timestamp(x_t6_timestamp)
    require_signature(
        await request.body(),
        x_t6_signature,
        settings.get("hmac_key_env", "T6_HMAC_KEY"),
    )


def create_app(
    *,
    store: AssetStore | None = None,
    config: dict[str, Any] | None = None,
) -> FastAPI:
    """Build the asset API.

    Tests and :mod:`mock_server` pass their own ``store``/``config``; the module
    level ``app`` uses ``inventory.json`` and ``config/t6_inputs.yaml``.
    """
    settings = config if config is not None else load_config()
    asset_store = store or AssetStore(
        cmdb.load(INVENTORY_PATH), source=feed_source(settings)
    )
    schema = load_schema()

    app = FastAPI(title="T2 Asset Feed", version="v1")
    app.state.store = asset_store
    app.state.config = settings
    app.state.schema = schema

    @app.get("/health")
    async def health(request: Request) -> dict[str, Any]:
        """Liveness plus feed freshness; ``source`` is the MOCK|LIVE switch."""
        current = request.app.state.store
        return {
            "status": "ok",
            "source": request.app.state.config.get("source", "MOCK"),
            "feed_age_seconds": current.feed_age_seconds(),
            "assets": len(current.assets()),
        }

    @app.get("/api/v1/assets")
    async def assets(request: Request, _: None = Depends(require_token)) -> dict[str, Any]:
        """Contract v1 asset feed, validated against the schema before it leaves."""
        payload = request.app.state.store.feed()
        try:
            jsonschema.validate(payload, request.app.state.schema)
        except jsonschema.ValidationError as exc:
            log.error("asset feed violates contracts/assets.schema.json: %s", exc.message)
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="asset feed violates contract v1",
            )
        return payload

    @app.post("/ingest/t6-neighbours", dependencies=[Depends(require_signed_t6_push)])
    async def ingest_t6_neighbours(request: Request, feed: NeighbourFeed) -> dict[str, int]:
        """Accept a signed T6 neighbour push and return how many entries were stored."""
        accepted = request.app.state.store.record_ingest(
            [neighbour.model_dump() for neighbour in feed.neighbours]
        )
        return {"accepted": accepted}

    return app


app = create_app()
