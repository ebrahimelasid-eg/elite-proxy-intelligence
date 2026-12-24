# ELITE PROXY INTELLIGENCE

Engine for collecting, validating and ranking proxy endpoints the operator is allowed to
use, plus a static mobile dashboard. Python 3.10+ (3.12 in CI), asyncio, SQLAlchemy/SQLite.

## What it does

1. **Sources** (`core/source_manager.py`, `sources/`): GitHub lists and commercial
   providers behind one interface. A repository with no licence file is blocked, not used.
2. **Import** (`core/import_engine.py`): TXT, CSV, JSON, manual paste, local files.
3. **Deduplication** (`core/deduplication.py`): identity is `host:port`; every source a
   proxy appeared in is kept, with first/last seen and hit counts.
4. **Validation** (`core/validation_engine.py`, `testing/`): connection, protocol
   detection, latency (mean/median/P95, outliers excluded but raw kept), stability,
   throughput, and privacy classification against an endpoint the operator owns.
5. **Scoring** (`core/scoring_engine.py`): 0-100 with an explainable breakdown. **The
   weights are provisional** - see `config/weights.yaml`.
6. **Export** (`export/export_manager.py`): TXT/CSV/JSON, per source/country/protocol/
   provider. Credentials are never exported unless explicitly requested and a key exists.
7. **Publish** (`core/publisher.py`): `data/results.json`, `data/meta.json`,
   `data/logs/*.jsonl`, mirrored into `docs/data/` for the dashboard.

## Run locally

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python main.py fetch                       # import configured sources
python testing/echo_server.py &            # local echo endpoint for testing
ELITE_ECHO_URL=http://127.0.0.1:8099 python main.py validate --limit 50
python main.py report                      # write results.json + docs/data
python main.py export --format csv --subset elite --out elite.csv
python -m pytest -q
```

## CI (GitHub Actions)

`.github/workflows/engine.yml`: a fetch job, a sharded validate matrix (checkpoints per
shard so a killed job resumes), and a merge job that folds the shard databases together
and commits `data/` plus `docs/data/`. Enable Pages on `main` / `docs` for the dashboard.

Secrets and variables:
- `ELITE_ECHO_URL` (variable): URL of the echo Worker.
- `ELITE_SECRET_KEY` (secret): key for encrypting provider credentials.
- `<PROVIDER>_USERNAME` / `<PROVIDER>_PASSWORD` / `<PROVIDER>_TOKEN` (secrets).

Never commit credentials. The published JSON contains none.

## Echo endpoint (privacy / latency / throughput target)

The engine only measures against an endpoint its operator owns: the Worker in
`worker/worker.js`. Deploy it with one command:

```bash
export CLOUDFLARE_API_TOKEN=...      # Account -> Workers Scripts -> Edit (no zone needed)
export CLOUDFLARE_ACCOUNT_ID=...
./scripts/deploy_worker.sh           # uploads, deploys to 100% of traffic, checks /health
```

Endpoints: `/ip` (client IP the edge observed + received headers), `/bytes?n=` (throughput),
`/health`. Point the engine at it with `ELITE_ECHO_URL`. The response carries the request's
own headers and the observed client IP only - no credential, key or account data.

## Honest numbers

Every count on the dashboard is a SQL query over `data/proxies.sqlite`. A source or
provider that cannot be used is reported with its reason, never replaced by a fake.
`Elite` is granted only when the privacy test passed against the operator's own endpoint
and the score, latency, stability and sample-count gates all pass.
