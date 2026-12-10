# Team 2: Asset, Configuration & Change Management
CADT-DigitalGov & Pay capstone. See `docs/` for threat model, control mapping, and interface agreements.

| Folder | Owner | Controls | What it does |
|---|---|---|---|
| asset-discovery/ | Member 1 | CM-8, CIS 1 | Scanner, CMDB, `/api/v1/assets` API |
| hardening/ | Member 2 | CM-6, CIS 4 | Ansible CIS role + daily drift audit |
| app-control/ | Member 3 | CM-7(5), CIS 2.5 | fapolicyd allowlisting, provisioning hook |
| container-security/ | Member 4 | CM-14, CIS 2.7 | Cosign signing, Kyverno admission policy |
| .github/workflows/ | Member 4 | CM-3 | CI: lint, tests, Trivy |
| docs/ | Member 5 | all | Compliance and QA documents |

## Quick start
```
cd asset-discovery && pip install -r requirements.txt && pytest
sudo python scanner.py --subnet <T6-approved-CIDR>
uvicorn api:app --port 8002
ansible-playbook -i inventory.ini hardening/playbooks/cis_levels.yml
sudo python hardening/audit/cis_audit.py --hostname <host> --post http://localhost:8002 --api-key change-me
sudo app-control/fapolicyd/setup.sh
container-security/cosign/sign_and_verify.sh <image>
```

## Interface contract (v1)
The asset feed is served on port **8002** and the payload is frozen in
`contracts/assets.schema.json` (additive changes only, recorded in `CHANGELOG.md`).

| Endpoint | Method | Purpose |
|---|---|---|
| `/health` | GET | liveness, `source`, `feed_age_seconds`, asset count; unauthenticated |
| `/api/v1/assets` | GET | contract v1 asset feed |
| `/ingest/t6-neighbours` | POST | T6 neighbour push, HMAC-SHA256 signed |

`/health` is deliberately open so uptime checks need no secret. `/api/v1/assets`
takes `Authorization: Bearer <token>` using `T3_TOKEN`, `T9_TOKEN` or `T6_TOKEN`;
the ingest endpoint is restricted to the configured `allowed_ingest_sources` and a
60-second timestamp window.

## Recovery package
`distribution/t2-recovery-package.tar.gz` is the restore bundle for Team 9: a
`git archive` of a tracked commit, so every file in it is source from this repo.
It restores the asset feed on a clean Debian/Ubuntu ARM64 VM — venv, pip install
from `deploy/requirements-arm64.txt`, `inventory.json` as the declared CMDB, no
database and no container image. Checksum: `distribution/SHA256SUMS`. Test it
with `deploy/verify.sh`; the full runbook is `docs/restore.md`. Rebuild it by
re-running `git archive` against the commit that introduced these files, *before*
`distribution/` is committed — archiving a later commit nests the old tarball
inside the new one.

## Rules
No direct pushes to `main`. Pull requests need 2 approvals and passing CI. Never commit private keys.