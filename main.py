#!/usr/bin/env python3
"""ELITE PROXY INTELLIGENCE - command line entry point.

    python main.py fetch                 # refresh every configured source and import
    python main.py import-file f.txt --source my_list
    python main.py validate --limit 500  # test candidates (shardable)
    python main.py run                   # fetch + validate + publish (what CI calls)
    python main.py report                # publish data/results.json and docs/data
    python main.py export --format csv --subset elite --out elite.csv
    python main.py schedule              # show what is due now, run nothing
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import signal
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from config.settings import Settings, load_settings  # noqa: E402
from core.address import Blocklist  # noqa: E402
from core.import_engine import ImportEngine  # noqa: E402
from core.publisher import Publisher  # noqa: E402
from core.scheduler import Scheduler  # noqa: E402
from core.source_manager import SourceManager  # noqa: E402
from core.trust_engine import SourceTrustEngine  # noqa: E402
from core.validation_engine import ValidationEngine  # noqa: E402
from database.repository import Repository  # noqa: E402
from export.export_manager import ExportManager  # noqa: E402
from security.secrets_manager import SecretsManager  # noqa: E402


def run_key() -> str:
    return os.environ.get("ELITE_RUN_KEY") or os.environ.get("GITHUB_RUN_ID") or "local"


def open_repo(settings: Settings) -> Repository:
    repo = Repository(settings.db_path)
    repo.create_all()
    return repo


async def _fetch(settings: Settings, repo: Repository, only=None) -> list:
    blocklist = Blocklist.from_yaml(settings.blocklist_file)
    manager = SourceManager(settings.sources_file, ROOT / "config" / "providers.yaml", blocklist,
                            policy_file=settings.policy_file)
    manager.load()
    # record every configured source so the Sources page shows all of them
    for adapter in manager.adapters.values():
        meta = await adapter.fetch_metadata()
        repo.upsert_source({
            "key": adapter.key,
            "name": getattr(adapter, "name", None) or meta.name,
            "kind": adapter.kind,
            "url": getattr(adapter, "docs_url", None) or meta.url,
            "license": meta.license,
            "license_status": meta.license_status,
            "enabled": True,
        })
    outcomes = await manager.fetch_all(only=only)
    importer = ImportEngine(repo, blocklist, SecretsManager(), batch_size=settings.engine.batch_size)
    source_ids = repo.source_ids()
    stats = []
    for key, outcome in outcomes.items():
        if outcome.status != "ok":
            repo.mark_source(key, outcome.status, outcome.error, outcome.metadata.__dict__ if outcome.metadata else None)
            repo.log("source_update", f"source {key} {outcome.status}: {outcome.error}",
                     level="error" if outcome.status in ("error", "blocked") else "warning",
                     detail={"source": key, "status": outcome.status, "error": outcome.error})
            stats.append({"source_key": key, "status": outcome.status, "error": outcome.error,
                          "received": 0, "unique_in_source": 0, "new_in_db": 0,
                          "existing_in_db": 0, "rejected": 0})
            continue
        result = importer.import_lines(key, outcome.candidates,
                                       default_protocol=getattr(outcome.metadata, "default_protocol", "unknown")
                                       if outcome.metadata else "unknown")
        repo.mark_source(key, "ok", "", outcome.metadata.__dict__ if outcome.metadata else None,
                         candidates=result.received, unique_contributed=result.unique_in_source)
        repo.log("import", f"imported {key}: {result.received} lines, {result.unique_in_source} unique, "
                           f"{result.new_in_db} new, {result.rejected} rejected",
                 detail=result.as_dict())
        stats.append({"source_key": key, "status": "ok", **result.as_dict()})
    await manager.close()

    # two scores, kept apart: technical quality is scored per proxy by the
    # validation engine; source trust is scored here, from the policy file and
    # what the source actually did on this fetch.
    trust_engine = SourceTrustEngine(settings.policy_file)
    for row in repo.list_sources():
        meta = row.get("last_metadata") or {}
        finding = trust_engine.evaluate(row["key"], meta.get("last_updated"),
                                        row["last_status"], row["candidates_seen"])
        repo.upsert_source({
            "key": row["key"], "name": row["name"], "kind": row["kind"], "url": row["url"],
            "license": row["license"], "license_status": row["license_status"],
            "enabled": row["enabled"],
            "trust_category": finding.category, "trust_score": finding.score,
            "trust_evidence": finding.as_dict(), "review_note": finding.note,
        })
    trust_counts = repo.recompute_proxy_trust()
    repo.log("source_update", f"source trust recomputed: {trust_counts}",
             detail={"trust": trust_counts})
    return stats


async def cmd_fetch(args) -> int:
    settings = load_settings()
    repo = open_repo(settings)
    stats = await _fetch(settings, repo, only=args.only)
    print(json.dumps({"import": stats, "counts": repo.counts()}, indent=2, ensure_ascii=False))
    repo.close()
    return 0


async def cmd_import_file(args) -> int:
    settings = load_settings()
    repo = open_repo(settings)
    repo.upsert_source({"key": args.source, "name": args.source, "kind": "file"})
    importer = ImportEngine(repo, Blocklist.from_yaml(settings.blocklist_file), SecretsManager())
    stats = importer.import_file(args.source, Path(args.path), default_protocol=args.protocol)
    repo.log("import", f"file import {args.path} -> {args.source}: {stats.unique_in_source} unique",
             detail=stats.as_dict())
    print(json.dumps(stats.as_dict(), indent=2))
    repo.close()
    return 0


async def cmd_validate(args) -> int:
    settings = load_settings()
    repo = open_repo(settings)
    engine = ValidationEngine(repo, settings)
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, engine.stop_requested.set)
        except NotImplementedError:  # pragma: no cover - windows
            pass
    result = await engine.run(run_key(), limit=args.limit,
                              shard_index=args.shard_index, shard_count=args.shard_count,
                              budget_seconds=getattr(args, "budget_seconds", 0) or 0)
    print(json.dumps(result, indent=2))
    repo.close()
    return 0


async def cmd_run(args) -> int:
    settings = load_settings()
    repo = open_repo(settings)
    import_stats = await _fetch(settings, repo, only=args.only)
    engine = ValidationEngine(repo, settings)
    result = await engine.run(run_key(), limit=args.limit,
                              shard_index=args.shard_index, shard_count=args.shard_count,
                              budget_seconds=getattr(args, "budget_seconds", 0) or 0)
    publisher = Publisher(repo, settings)
    published = publisher.publish(run={**result, "import": import_stats})
    print(json.dumps({"import": import_stats, "validation": result,
                      "published": published}, indent=2, ensure_ascii=False))
    repo.close()
    return 0


async def cmd_report(args) -> int:
    settings = load_settings()
    repo = open_repo(settings)
    publisher = Publisher(repo, settings)
    published = publisher.publish(run={"note": "report only, no run in this process"})
    print(json.dumps(published, indent=2))
    repo.close()
    return 0


async def cmd_schedule(args) -> int:
    settings = load_settings()
    repo = open_repo(settings)
    plan = Scheduler(repo, settings).plan()
    print(json.dumps(plan.as_dict(), indent=2))
    repo.close()
    return 0


async def cmd_export(args) -> int:
    settings = load_settings()
    repo = open_repo(settings)
    manager = ExportManager(repo, SecretsManager())
    filters = {"protocol": args.protocol, "country": args.country, "provider": args.provider,
               "source_key": args.source_key}
    outcome = manager.export(subset=args.subset, fmt=args.format, out_path=Path(args.out),
                             filters={k: v for k, v in filters.items() if v},
                             include_credentials=args.include_credentials)
    print(json.dumps(outcome, indent=2))
    repo.close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="elite-proxy-intelligence")
    sub = parser.add_subparsers(dest="command", required=True)

    fetch = sub.add_parser("fetch", help="fetch and import every enabled source")
    fetch.add_argument("--only", nargs="*", default=None)
    fetch.set_defaults(func=cmd_fetch)

    imp = sub.add_parser("import-file", help="import a local TXT/CSV/JSON file")
    imp.add_argument("path")
    imp.add_argument("--source", required=True)
    imp.add_argument("--protocol", default="unknown")
    imp.set_defaults(func=cmd_import_file)

    val = sub.add_parser("validate", help="test candidates")
    val.add_argument("--limit", type=int, default=0)
    val.add_argument("--budget-seconds", type=float,
                     default=float(os.environ.get("ELITE_BUDGET_SECONDS", 0) or 0),
                     help="stop cleanly after this many seconds and still publish")
    val.add_argument("--shard-index", type=int, default=int(os.environ.get("ELITE_SHARD_INDEX", 0)))
    val.add_argument("--shard-count", type=int, default=int(os.environ.get("ELITE_SHARD_COUNT", 1)))
    val.set_defaults(func=cmd_validate)

    run = sub.add_parser("run", help="fetch + validate + publish")
    run.add_argument("--limit", type=int, default=0)
    run.add_argument("--only", nargs="*", default=None)
    run.add_argument("--shard-index", type=int, default=int(os.environ.get("ELITE_SHARD_INDEX", 0)))
    run.add_argument("--shard-count", type=int, default=int(os.environ.get("ELITE_SHARD_COUNT", 1)))
    run.set_defaults(func=cmd_run)

    report = sub.add_parser("report", help="publish results.json and docs data")
    report.set_defaults(func=cmd_report)

    sched = sub.add_parser("schedule", help="show what is due now")
    sched.set_defaults(func=cmd_schedule)

    exp = sub.add_parser("export", help="export a subset")
    exp.add_argument("--format", choices=["txt", "csv", "json"], default="json")
    exp.add_argument("--subset", default="elite")
    exp.add_argument("--out", required=True)
    exp.add_argument("--protocol")
    exp.add_argument("--country")
    exp.add_argument("--provider")
    exp.add_argument("--source-key")
    exp.add_argument("--include-credentials", action="store_true")
    exp.set_defaults(func=cmd_export)
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return asyncio.run(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
