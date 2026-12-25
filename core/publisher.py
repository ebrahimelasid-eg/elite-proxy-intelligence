"""Publishes machine-readable results for the dashboard.

Outputs (spec: "results are committed back and published as JSON"):
    data/results.json      full machine-readable result set
    data/meta.json         run stats, honest counts, reasons for anything missing
    data/logs/<type>.jsonl the five log types
    docs/data/*.json       the same files where the static dashboard reads them

Every number here is a query over the database.  Nothing is incremented by
hand, so a number that appears on the dashboard can always be traced back.
"""
from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Dict, List, Optional

from config.settings import Settings

SCHEMA_VERSION = 1
ELITE_PAGE_LIMIT = 5000


class Publisher:
    def __init__(self, repository, settings: Settings):
        self.repo = repository
        self.settings = settings

    # ------------------------------------------------------------------ build
    def build(self, run: Optional[dict] = None, import_stats: Optional[List[dict]] = None,
              provider_states: Optional[List[dict]] = None) -> Dict[str, dict]:
        counts = self.repo.counts()
        total = counts.get("candidates_total") or 0
        tested = counts.get("tested") or 0
        coverage = {
            "tested": tested,
            "candidates_total": total,
            "untested": max(0, total - tested),
            "coverage_pct": round(tested / total * 100, 2) if total else 0.0,
            "partial": bool(total and tested < total),
        }
        counts["coverage"] = coverage
        counts["partial"] = coverage["partial"]
        counts["coverage_pct"] = coverage["coverage_pct"]
        sources = self.repo.source_breakdown()
        elite_rows = self.repo.elite_rows(limit=ELITE_PAGE_LIMIT, filters={"elite_only": True})
        pending_rows = self.repo.pending_review_rows(limit=ELITE_PAGE_LIMIT)
        working_rows = self.repo.elite_rows(limit=ELITE_PAGE_LIMIT, filters={"elite_only": False})
        countries = sorted({r["country"] for r in working_rows if r["country"]})
        protocols = sorted({r["protocol"] for r in working_rows if r["protocol"]})
        provider_keys = sorted({r["provider"] for r in working_rows if r["provider"]})
        asns = sorted({r["asn"] for r in working_rows if r["asn"]})

        providers = provider_states or [
            {"key": row["key"], "name": row["name"],
             "status": row["last_status"], "reason": row["last_error"],
             "docs_url": row["url"], "candidates_seen": row["candidates_seen"]}
            for row in sources if row["kind"] == "provider"
        ]

        results = {
            "schema_version": SCHEMA_VERSION,
            "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "run": run or {},
            "counts": counts,
            "sources": sources,
            "providers": providers,
            "elite": elite_rows,
            "pending_review": pending_rows,
            "working": working_rows,
            "filters": {"countries": countries, "protocols": protocols,
                        "providers": provider_keys, "asns": asns},
        }
        meta = {
            "schema_version": SCHEMA_VERSION,
            "generated_at": results["generated_at"],
            "run": run or {},
            "counts": counts,
            "import": import_stats or [],
            "sources": sources,
            "providers": providers,
            "notes": [
                "counts come from SQL queries over data/proxies.sqlite",
                f"elite list published up to {ELITE_PAGE_LIMIT} rows; elite_total is the true count",
                "privacy verdicts require a completed test against the operator-owned echo endpoint",
                "coverage.tested counts every address the engine has tested at least once; when it is "
                "below candidates_total the report is partial and the dashboard says so",
            ],
            "coverage": coverage,
            "elite_total": counts.get("elite", 0),
            "elite_published": len(elite_rows),
            "pending_review_total": counts.get("trust_pending", 0),
            "pending_review_published": len(pending_rows),
        }
        return {"results": results, "meta": meta}

    # ----------------------------------------------------------------- write
    def publish(self, run: Optional[dict] = None, import_stats: Optional[List[dict]] = None,
                provider_states: Optional[List[dict]] = None) -> dict:
        bundle = self.build(run, import_stats, provider_states)
        data_dir = Path(self.settings.db_path).parent
        data_dir.mkdir(parents=True, exist_ok=True)
        docs_dir = Path(self.settings.docs_data_dir)
        docs_dir.mkdir(parents=True, exist_ok=True)
        written = []
        for name, payload in (("results.json", bundle["results"]), ("meta.json", bundle["meta"])):
            text = json.dumps(payload, ensure_ascii=False)
            for target in (data_dir / name, docs_dir / name):
                target.write_text(text, encoding="utf-8")
                written.append(str(target))
        written.extend(self._write_logs(data_dir))
        return {"files": written, "counts": bundle["results"]["counts"],
                "elite_published": bundle["meta"]["elite_published"]}

    def _write_logs(self, data_dir: Path) -> List[str]:
        log_dir = data_dir / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        written = []
        for log_type in ("import", "test", "error", "source_update", "admin"):
            rows = self.repo.recent_logs(limit=2000, log_type=log_type)
            path = log_dir / f"{log_type}.jsonl"
            path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows),
                            encoding="utf-8")
            written.append(str(path))
        return written
