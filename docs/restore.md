# Restoring `t2-assets` from the recovery package

Runbook for Team 9 to stand the T2 asset feed up from scratch on a clean
Debian/Ubuntu ARM64 VM, using `t2-recovery-package.tar.gz` only.

The package is a `git archive` of a single commit: every file in it is a tracked
source file. Nothing is built, nothing is copied from a running host.

## Architecture

| Fact about the live host | Value |
|---|---|
| `uname -m` | `x86_64` |
| `dpkg --print-architecture` | `amd64` |
| `/etc/debian_version` | `13.6` |
| `python3 --version` | `Python 3.13.5` |
| `nproc` | `2` |
| `free -m` | 4096 MB total, 3997 MB available |

The running host is x86-64. The application is pure Python: `fastapi`
(plus `pydantic`), `pyyaml`, `jsonschema` and `httpx`, every one of them source
that the local Python interpreter turns into bytecode. There is no C extension
in our own code, no native module we compiled, and no architecture-specific
artefact in Git.

**Why source and not a container image.** A container image is built *for one
architecture*: the image on the live host is an x86-64/amd64 image and the
kernel refuses to execute its binaries on an ARM64 VM (`exec format error`)
unless an emulator such as QEMU binfmt is installed. Shipping source sidesteps
that entirely, because source has no architecture — the same tarball installs on
`aarch64` and on `x86_64`. Source also means the restore is auditable: the files
in the package are the files in the Git commit, byte for byte, and the payload
the API serves is the payload the contract test validated.

**Which dependency was compiled, and how we avoided it.** Upstream
`asset-discovery/requirements.txt` installs `uvicorn[standard]`. The `[standard]`
extra pulls compiled dependencies:

| Package | Pulled by `uvicorn[standard]` | Why it is a problem on a fresh ARM64 VM |
|---|---|---|
| `uvloop` | yes | Cython/C extension, needs a prebuilt wheel or a compiler + libuv headers |
| `httptools` | yes | C extension for the HTTP parser |
| `watchfiles` | yes | Rust extension (`--reload` support only) |
| `websockets` | yes | C-accelerated extension |

The restore uses `deploy/requirements-arm64.txt`, which pins plain `uvicorn`:
the same ASGI server, running on the standard-library `asyncio` event loop and
the pure-Python `h11` HTTP parser. Without the extra, `pip install` needs no C
toolchain, no Rust toolchain and no architecture-specific build of uvicorn.

One caveat worth knowing: `fastapi` depends on `pydantic`, whose `pydantic-core`
is a compiled Rust extension. It is not avoidable in FastAPI v2, but it ships
prebuilt `manylinux_2_17_aarch64` wheels, so `pip` still never invokes a
compiler on the VM. If `pip` ever tries to build `pydantic-core` from source, its
wheel is missing for that Python version — install a Python release that has
wheels (for example the OS `python3`, 3.11 through 3.13) rather than trying to
compile Rust.

## Prerequisites

On a clean Debian 12/13 or Ubuntu 22.04/24.04 ARM64 VM:

```sh
sudo apt-get update
sudo apt-get install -y python3 python3-venv curl
```

- `python3` 3.11 or newer (`python3 --version`)
- `python3-venv` (the `venv` module; Debian ships it separately)
- `curl` (for the verification script and the manual checks)

Optional, only for the systemd install: `systemd` (already present on any
Debian/Ubuntu VM).

Nothing else is required. No Docker, no compiler, no database.

## Step-by-step restore

All commands run as a normal user with `sudo` where marked. The examples use
`/opt/t2` as the deployment directory; any directory works, adjust paths.

### 1. Unpack the package and check the checksum

`distribution/SHA256SUMS` records the tarball's path as
`distribution/t2-recovery-package.tar.gz`, so verify from the directory that
holds `distribution/` (the repo root, or the delivery folder with that layout):

```sh
sha256sum -c distribution/SHA256SUMS      # expect: ...t2-recovery-package.tar.gz: OK
sudo mkdir -p /opt/t2
sudo tar -xzf distribution/t2-recovery-package.tar.gz -C /opt/t2 --strip-components=1
```

If the two files were delivered flat instead, compare directly:
`sha256sum t2-recovery-package.tar.gz` against the hash in `SHA256SUMS`.

The archive has the prefix `t2-recovery/`, so `--strip-components=1` puts
`asset-discovery/`, `contracts/`, `deploy/` and the rest directly in `/opt/t2`.

### 2. Create the virtual environment and install dependencies

```sh
cd /opt/t2
python3 -m venv .venv
.venv/bin/pip install -r deploy/requirements-arm64.txt
```

`deploy/requirements-arm64.txt`, not `asset-discovery/requirements.txt`: the
latter installs `uvicorn[standard]` and its compiled dependencies.

### 3. Create the environment file

```sh
sudo install -d -m 700 /etc/t2
sudo install -m 600 deploy/env/t2.env.example /etc/t2/t2.env
sudo editor /etc/t2/t2.env       # replace every REPLACE_ME
```

The file must be mode `600`, owned by `root:root`, and live **outside** the code
checkout (`/etc/t2/t2.env`). It holds four values:

| Variable | Consumer | Effect when set |
|---|---|---|
| `T3_TOKEN` | Team 3 | accepted as a bearer token on `/api/v1/assets` |
| `T9_TOKEN` | Team 9 | same |
| `T6_TOKEN` | Team 6 | same |
| `T6_HMAC_KEY` | Team 6 | HMAC-SHA256 key for `POST /ingest/t6-neighbours` |

Use independent random values, for example `openssl rand -hex 32` per line.

If **no** token is set, the API stays open and logs
`No consumer tokens set...` — fine for a smoke test, wrong for anything else. If
`T6_HMAC_KEY` is empty, unsigned T6 pushes are accepted with a warning.

### 4. Start the API on port 8002

Foreground, for a first check:

```sh
cd /opt/t2/asset-discovery
set -a; . /etc/t2/t2.env; set +a
../.venv/bin/uvicorn api:app --host 0.0.0.0 --port 8002
```

`uvicorn` must be started from `asset-discovery/`: `api.py` imports `cmdb` as a
top-level module and resolves `../inventory.json`, `../contracts/` and
`../config/` relative to its own location, so the working directory matters.

### 5. Optional: install as a systemd service

The unit is `deploy/systemd/t2-assets.service` and expects exactly the layout
above (`/opt/t2`, `/opt/t2/.venv`, `/etc/t2/t2.env`, port 8002):

```sh
sudo install -m 644 deploy/systemd/t2-assets.service /etc/systemd/system/t2-assets.service
sudo systemctl daemon-reload
sudo systemctl enable --now t2-assets
systemctl status t2-assets --no-pager
```

Its `ExecStart` is:

```
ExecStart=/opt/t2/.venv/bin/uvicorn api:app --host 0.0.0.0 --port 8002
```

If the service will not start, check `systemctl status` first, then
`journalctl -u t2-assets -n 50`. A missing `/etc/t2/t2.env` makes systemd fail
before Python is even reached.

## Data: there is no database and no dump

`inventory.json` **is** the data. The API loads it at startup as the declared
CMDB (`cmdb.load`) and reconciles it against observations held in memory. There
is no database, so there is no dump to restore, and a restore of the package is
a restore of the full declared state.

- Path: `/opt/t2/inventory.json` (tracked in Git, in the package).
- Contents: **11 hosts**, version `2026-w1`, source `t6-intended-ports-draft`,
  spread over the `dmz`, `core`, `enclave` and `mgmt` zones.
- Expected asset count from `/health` and `/api/v1/assets`: **11**.

`config/t6_inputs.yaml` must keep `source: MOCK` for an offline restore. `MOCK`
makes the API report `"source": "MOCK"` and serves the declared inventory
without contacting T6; switching it to `LIVE` sets the contract's `source` to
`own_scan` and expects a live scanner and neighbour feed that are not part of
this package.

Observations are in memory only: a restart drops the observed state and every
declared host comes back `approved` with `observed: false`. That is the intended
behaviour, not data loss.

## Verification

Start with the script:

```sh
export T2_TOKEN="$(sudo sed -n 's/^T3_TOKEN=//p' /etc/t2/t2.env)"
bash deploy/verify.sh http://127.0.0.1:8002
```

It takes the base URL as `$1` (default `http://127.0.0.1:8002`), reads the token
from `$T2_TOKEN`, prints `PASS`/`FAIL` per check and exits non-zero if any check
fails. It checks: `/health` returns 200 and contains `assets`; if a token is set,
`/api/v1/assets` returns 200 with exactly 11 assets; and, if `jsonschema` is
installed, the payload validates against `contracts/assets.schema.json`.

Manual checks, and what each one must return.

### 1. `/health` — no token

```sh
curl -s http://127.0.0.1:8002/health
```

Expected (field order is fixed by the handler):

```json
{"status":"ok","source":"MOCK","feed_age_seconds":null,"assets":11}
```

`200`. `feed_age_seconds` is `null` until the first observation lands, so `null`
is correct on a fresh restore. `assets: 11` is the count.

### 2. `/api/v1/assets` without a token — must be refused

```sh
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8002/api/v1/assets
```

Expected `401` once any of `T3_TOKEN`/`T9_TOKEN`/`T6_TOKEN` is set. If this
returns `200`, the tokens did not reach the process.

### 3. `/api/v1/assets` with a bearer token

```sh
curl -s -H "Authorization: Bearer ${T2_TOKEN}" http://127.0.0.1:8002/api/v1/assets \
  | python3 -m json.tool | head -20
```

Expected `200` and a payload shaped like:

```json
{
    "version": "v1",
    "generated_at": "2026-01-01T00:00:00Z",
    "feed_age_seconds": null,
    "source": "mock",
    "assets": [
        {
            "hostname": "portal",
            "ip": "10.10.10.10",
            "mac": null,
            "owner": "T4",
            "os": null,
            "status": "approved",
            "observed": false,
            "last_seen": "2026-01-01T00:00:00Z",
            "cis_compliance": null,
            "unexpected_ports": [],
            "zone": "dmz"
        }
    ]
}
```

`assets` has 11 entries, ordered by IP address, beginning `10.10.10.10` (portal)
and ending `10.10.40.15` (jump-host). `generated_at` and `last_seen` are the
startup timestamp and will differ between restores; compare them only by format.

### 4. Diff against `reports/assets-for-t3.json`

`reports/assets-for-t3.json` is the reference feed Team 3 was handed. It is a
runtime artefact excluded by `.gitignore` (`reports/*.json`), so it is **not**
inside the tarball; copy it next to the restored tree or keep it on the evidence
drive. Compare the stable fields only — `generated_at`, `last_seen` and
`feed_age_seconds` are timestamps and are expected to differ:

```sh
curl -s -H "Authorization: Bearer ${T2_TOKEN}" http://127.0.0.1:8002/api/v1/assets \
  > /tmp/restored-feed.json

python3 - /tmp/restored-feed.json reports/assets-for-t3.json <<'PY'
import json
import sys

FIELDS = ("hostname", "ip", "owner", "zone", "status", "unexpected_ports")


def project(document):
    return [{field: asset.get(field) for field in FIELDS} for asset in document["assets"]]


restored = project(json.load(open(sys.argv[1])))
reference = project(json.load(open(sys.argv[2])))
print("MATCH" if restored == reference else "DIFFERS")
PY
```

Expected: `MATCH`. Any `DIFFERS` means either `inventory.json` in the package was
changed or the reference report was produced from a different `inventory.json`;
print both projections to see which host moved.

## What is NOT in this package, and why

| Not included | Why |
|---|---|
| **T6 neighbour feed** | T6 owns it. The restore runs `source: MOCK` and serves the declared inventory; a live feed needs T6's scanner, its `allowed_ingest_sources` allowlist and its `T6_HMAC_KEY`, none of which are T2's to ship. |
| **HSM keys** | The lab has no HSM. Secrets live in `/etc/t2/t2.env` on the target host (mode 600, outside the checkout) and are re-issued on restore (`openssl rand -hex 32`). Shipping them in a Git-derived tarball would put them in version control forever. |
| **cosign private key** | `cosign.key` and `cosign.password` are signing keys and are `.gitignore`d on purpose. Only the public key (`reports/cosign.pub`) is published; the private key stays with Member 4. A recovered host verifies signatures, it does not need to create them. |
| **Database dump** | There is no database. See above. |
| **`.venv/`, `__pycache__/`, `reports/*.json`, `evidence/*.log`** | Generated on the host, excluded by `.gitignore`, and rebuilt by steps 2 and 3 above. |
| **The Git history** | The tarball is a snapshot of one commit, not a clone. Re-clone from `git@github.com:soumey-art/PCE---capstone-project.git` if history is needed. |
