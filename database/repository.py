"""Database access layer: bulk import, candidate selection, results, stats.

Bulk paths use Core SQL with ``executemany`` because a full import is hundreds
of thousands of rows; read paths use the ORM.  Both go through one engine so a
single SQLite file holds everything and a GitHub Actions run can commit it.
"""
from __future__ import annotations

import datetime as dt
import zlib
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from sqlalchemy import bindparam, create_engine, event, func, select, text, update
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from database.models import (
    Base,
    LogEntry,
    Proxy,
    ProxySource,
    ShardState,
    Source,
    StateChange,
    TestResult,
    TestRun,
    utcnow,
)

SCHEMA_VERSION = 1


def _iso(value: Optional[dt.datetime]) -> Optional[str]:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=dt.timezone.utc)
    return value.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def hash_key(address: str) -> int:
    return zlib.crc32(address.encode("utf-8")) & 0x7FFFFFFF


class Repository:
    def __init__(self, db_path: Path | str):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.engine: Engine = create_engine(
            f"sqlite:///{self.db_path}", future=True, connect_args={"timeout": 30}
        )
        self._install_pragmas()
        self.Session = sessionmaker(bind=self.engine, expire_on_commit=False, future=True)

    # ------------------------------------------------------------------ setup
    def _install_pragmas(self) -> None:
        @event.listens_for(self.engine, "connect")
        def _set_pragmas(dbapi_conn, _record):  # pragma: no cover - driver hook
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA synchronous=NORMAL")
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA temp_store=MEMORY")
            cur.close()

    def create_all(self) -> None:
        Base.metadata.create_all(self.engine)
        self.ensure_columns()

    NEW_COLUMNS = {
        "sources": [
            ("trust_category", "VARCHAR(24) DEFAULT 'review_required'"),
            ("trust_score", "FLOAT DEFAULT 0"),
            ("trust_evidence", "JSON"),
            ("review_note", "TEXT DEFAULT ''"),
        ],
        "proxies": [
            ("source_trust_score", "FLOAT DEFAULT 0"),
            ("source_trust_status", "VARCHAR(16) DEFAULT 'pending'"),
            ("browser_usable", "BOOLEAN DEFAULT 0"),
            ("browser_usable_reason", "VARCHAR(64)"),
        ],
    }

    def ensure_columns(self) -> None:
        """Idempotent migration: add columns introduced after the first schema.

        A database created before the two-score change keeps all of its rows and
        gains the new columns in place; nothing is dropped or rebuilt.
        """
        with self.engine.begin() as conn:
            for table, columns in self.NEW_COLUMNS.items():
                existing = {row[1] for row in conn.exec_driver_sql(
                    "PRAGMA table_info(%s)" % table).all()}
                for name, ddl in columns:
                    if name not in existing:
                        conn.exec_driver_sql("ALTER TABLE %s ADD COLUMN %s %s" % (table, name, ddl))

    def close(self) -> None:
        self.engine.dispose()

    def __enter__(self) -> "Repository":
        self.create_all()
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # ---------------------------------------------------------------- sources
    def upsert_source(self, spec: dict) -> int:
        with self.Session() as s:
            row = s.scalar(select(Source).where(Source.key == spec["key"]))
            if row is None:
                row = Source(key=spec["key"], name=spec.get("name", spec["key"]),
                             kind=spec.get("kind", "github_list"), url=spec.get("url", ""),
                             license=spec.get("license", "unknown"),
                             license_status=spec.get("license_status", "unverified"),
                             enabled=bool(spec.get("enabled", True)),
                             trust_category=spec.get("trust_category", "review_required"),
                             trust_score=float(spec.get("trust_score", 0.0)),
                             trust_evidence=spec.get("trust_evidence"),
                             review_note=spec.get("review_note", ""))
                s.add(row)
            else:
                row.name = spec.get("name", row.name)
                row.url = spec.get("url", row.url)
                row.license = spec.get("license", row.license)
                row.license_status = spec.get("license_status", row.license_status)
                row.enabled = bool(spec.get("enabled", row.enabled))
                row.trust_category = spec.get("trust_category", row.trust_category)
                row.trust_score = float(spec.get("trust_score", row.trust_score))
                row.trust_evidence = spec.get("trust_evidence", row.trust_evidence)
                row.review_note = spec.get("review_note", row.review_note)
            s.commit()
            return row.id

    def source_ids(self) -> Dict[str, int]:
        with self.Session() as s:
            return {key: sid for key, sid in s.execute(select(Source.key, Source.id))}

    def mark_source(self, key: str, status: str, error: str = "", metadata: Optional[dict] = None,
                    candidates: int = 0, unique_contributed: Optional[int] = None) -> None:
        with self.Session() as s:
            row = s.scalar(select(Source).where(Source.key == key))
            if row is None:
                return
            row.last_fetch_at = utcnow()
            row.last_status = status
            row.last_error = error[:2000]
            row.last_metadata = metadata or row.last_metadata
            row.candidates_seen = candidates or row.candidates_seen
            if unique_contributed is not None:
                row.unique_contributed = unique_contributed
            s.commit()

    def list_sources(self) -> List[dict]:
        with self.Session() as s:
            rows = s.scalars(select(Source).order_by(Source.key)).all()
            return [
                {
                    "key": r.key, "name": r.name, "kind": r.kind, "url": r.url,
                    "license": r.license, "license_status": r.license_status,
                    "enabled": r.enabled, "last_status": r.last_status,
                    "last_fetch_at": _iso(r.last_fetch_at), "last_error": r.last_error,
                    "candidates_seen": r.candidates_seen, "unique_contributed": r.unique_contributed,
                    "last_metadata": r.last_metadata,
                    "trust_category": r.trust_category, "trust_score": r.trust_score,
                    "trust_evidence": r.trust_evidence, "review_note": r.review_note,
                }
                for r in rows
            ]

    # ----------------------------------------------------------- bulk import
    def import_candidates(self, rows: Sequence[Tuple[str, str, str, int, Optional[str], Optional[str], List[str], str]],
                          source_ids: Dict[str, int], batch_size: int = 20000) -> dict:
        """rows: (address, protocol, host, port, username_enc, password_enc, source_keys, raw_line)."""
        inserted = updated = links = 0
        now = utcnow()
        now_s = _iso(now)
        with self.engine.begin() as conn:
            for start in range(0, len(rows), batch_size):
                batch = rows[start:start + batch_size]
                addresses = [r[0] for r in batch]
                in_clause = text(
                    "SELECT address FROM proxies WHERE address IN :addrs"
                ).bindparams(bindparam("addrs", expanding=True))
                existing = set(conn.execute(in_clause, {"addrs": addresses}).scalars())
                payload = [
                    {
                        "address": r[0], "protocol": r[1], "host": r[2], "port": r[3],
                        "username_enc": r[4], "password_enc": r[5],
                        "has_auth": 1 if r[4] else 0,
                        "hash_key": hash_key(r[0]),
                        "first_seen_at": now_s, "last_seen_at": now_s,
                    }
                    for r in batch
                ]
                conn.execute(
                    text(
                        "INSERT INTO proxies (address, protocol, host, port, username_enc, password_enc,"
                        " has_auth, hash_key, status, network_type, endpoint_kind, anonymity, score,"
                        " samples, consecutive_failures, first_seen_at, last_seen_at,"
                        " source_trust_score, source_trust_status)"
                        " VALUES (:address, :protocol, :host, :port, :username_enc, :password_enc,"
                        " :has_auth, :hash_key, 'new', 'unknown', 'proxy', 'privacy_unknown', 0, 0, 0,"
                        " :first_seen_at, :last_seen_at, 0, 'pending')"
                        " ON CONFLICT(address) DO UPDATE SET last_seen_at=excluded.last_seen_at"
                    ),
                    payload,
                )
                link_rows = []
                for r in batch:
                    for key in r[6]:
                        sid = source_ids.get(key)
                        if sid is None:
                            continue
                        link_rows.append({"address": r[0], "source_id": sid,
                                          "first_seen_at": now_s, "last_seen_at": now_s,
                                          "raw_line": r[7][:400]})
                if link_rows:
                    conn.execute(
                        text(
                            "INSERT INTO proxy_sources (proxy_id, source_id, first_seen_at,"
                            " last_seen_at, times_seen, raw_line)"
                            " SELECT p.id, :source_id, :first_seen_at, :last_seen_at, 1, :raw_line"
                            " FROM proxies p WHERE p.address = :address"
                            " ON CONFLICT(proxy_id, source_id) DO UPDATE SET"
                            " last_seen_at=excluded.last_seen_at,"
                            " times_seen=proxy_sources.times_seen+1"
                        ),
                        link_rows,
                    )
                    links += len(link_rows)
                inserted += len(batch) - len(existing)
                updated += len(existing)
        return {"inserted": inserted, "updated": updated, "source_links": links}

    # ------------------------------------------------------------ test runs
    def start_run(self, mode: str, shard_index: int, shard_count: int, config: dict) -> int:
        with self.Session() as s:
            run = TestRun(mode=mode, shard_index=shard_index, shard_count=shard_count, config_json=config)
            s.add(run)
            s.commit()
            return run.id

    def finish_run(self, run_id: int, tested: int, passed: int, failed: int, skipped: int,
                   notes: str = "", complete: bool = True) -> None:
        with self.Session() as s:
            run = s.get(TestRun, run_id)
            if run is None:
                return
            run.finished_at = utcnow()
            run.tested, run.passed, run.failed, run.skipped = tested, passed, failed, skipped
            run.notes = notes[:4000]
            run.complete = complete
            s.commit()

    def next_candidates(self, limit: int, shard_index: int = 0, shard_count: int = 1,
                        after_id: int = 0, now: Optional[dt.datetime] = None) -> List[dict]:
        now_s = _iso(now or utcnow())
        with self.Session() as s:
            stmt = (
                select(Proxy)
                .where(Proxy.id > after_id)
                .where((Proxy.hash_key % max(1, shard_count)) == shard_index % max(1, shard_count))
                .where((Proxy.next_eligible_at.is_(None)) | (Proxy.next_eligible_at <= now_s))
                .order_by(Proxy.id)
                .limit(limit)
            )
            return [
                {
                    "id": p.id, "address": p.address, "protocol": p.protocol, "host": p.host,
                    "port": p.port, "status": p.status, "username_enc": p.username_enc,
                    "password_enc": p.password_enc, "network_type": p.network_type,
                    "provider_key": p.provider_key,
                    "source_trust_status": p.source_trust_status,
                    "consecutive_failures": p.consecutive_failures,
                }
                for p in s.scalars(stmt)
            ]

    def record_result(self, proxy_id: int, run_id: Optional[int], kind: str, success: bool,
                      error_code: Optional[str] = None, error_detail: Optional[str] = None,
                      connect_ms: Optional[float] = None, ttfb_ms: Optional[float] = None,
                      total_ms: Optional[float] = None, throughput_kbps: Optional[float] = None,
                      exit_ip: Optional[str] = None, verdict: Optional[str] = None,
                      raw: Optional[dict] = None) -> None:
        with self.Session() as s:
            s.add(TestResult(proxy_id=proxy_id, run_id=run_id, kind=kind, success=success,
                             error_code=error_code, error_detail=(error_detail or "")[:2000] or None,
                             connect_ms=connect_ms, ttfb_ms=ttfb_ms, total_ms=total_ms,
                             throughput_kbps=throughput_kbps, exit_ip=exit_ip, verdict=verdict,
                             raw_json=raw))
            s.commit()

    def apply_outcome(self, proxy_id: int, fields: dict, reason: str = "") -> Optional[str]:
        """Update a proxy row; returns the previous status if it changed."""
        with self.Session() as s:
            row = s.get(Proxy, proxy_id)
            if row is None:
                return None
            prev = row.status
            for k, v in fields.items():
                setattr(row, k, v)
            if "status" in fields and fields["status"] != prev:
                s.add(StateChange(proxy_id=proxy_id, from_status=prev, to_status=fields["status"],
                                  reason=reason[:200]))
            s.commit()
            return prev if prev != row.status else None

    # ---------------------------------------------------------------- logging
    def log(self, log_type: str, message: str, level: str = "info",
            detail: Optional[dict] = None) -> LogEntry:
        with self.Session() as s:
            entry = LogEntry(log_type=log_type, level=level, message=message[:4000], detail=detail)
            s.add(entry)
            s.commit()
            s.refresh(entry)
            return entry

    def recent_logs(self, limit: int = 200, log_type: Optional[str] = None) -> List[dict]:
        with self.Session() as s:
            stmt = select(LogEntry).order_by(LogEntry.ts.desc()).limit(limit)
            if log_type:
                stmt = select(LogEntry).where(LogEntry.log_type == log_type).order_by(
                    LogEntry.ts.desc()).limit(limit)
            return [
                {"ts": _iso(r.ts), "type": r.log_type, "level": r.level, "message": r.message,
                 "detail": r.detail}
                for r in s.scalars(stmt)
            ]

    # ---------------------------------------------------------- shard resume
    def shard_checkpoint(self, run_key: str, shard_index: int) -> Optional[dict]:
        with self.Session() as s:
            row = s.scalar(select(ShardState).where(ShardState.run_key == run_key,
                                                    ShardState.shard_index == shard_index))
            if row is None:
                return None
            return {"cursor_id": row.cursor_id, "done_count": row.done_count,
                    "updated_at": _iso(row.updated_at)}

    def save_shard_checkpoint(self, run_key: str, shard_index: int, cursor_id: int, done_count: int) -> None:
        with self.Session() as s:
            row = s.scalar(select(ShardState).where(ShardState.run_key == run_key,
                                                    ShardState.shard_index == shard_index))
            if row is None:
                s.add(ShardState(run_key=run_key, shard_index=shard_index, cursor_id=cursor_id,
                                 done_count=done_count))
            else:
                row.cursor_id = cursor_id
                row.done_count = done_count
            s.commit()

    # -------------------------------------------------------------- reporting

    # ----------------------------------------------------------- trust reasons
    def _trust_reasons(self, s, proxy_ids):
        """Per-proxy source-trust reason, so a row can never be read as approved.

        One query for all rows; a proxy seen in several sources reports the
        strictest one, which is what decides whether it may ever reach Elite.
        """
        if not proxy_ids:
            return {}
        rows = s.execute(
            select(ProxySource.proxy_id, Source.key, Source.trust_category,
                   Source.trust_score, Source.license, Source.license_status, Source.review_note)
            .join(Source, Source.id == ProxySource.source_id)
            .where(ProxySource.proxy_id.in_(proxy_ids))
        ).all()
        rank = {"excluded": 3, "review_required": 2, "public_open": 1, "licensed_trusted": 0}
        out = {}
        for proxy_id, key, category, score, license_, license_status, note in rows:
            category = category or "review_required"
            if license_ in (None, "", "none", "unknown") or (license_status or "") != "verified":
                reason = ("licence not verified for source " + str(key) +
                          " (recorded: " + str(license_ or "none") + ", " +
                          str(license_status or "unverified") + ")")
            elif category == "review_required":
                reason = note or ("source " + str(key) + " is flagged for review")
            elif category == "excluded":
                reason = note or ("source " + str(key) + " is excluded")
            else:
                reason = "source " + str(key) + " settled (" + str(category) + ")"
            item = {"trust_source": key, "trust_category": category,
                    "source_trust_score": round(score or 0.0, 1), "trust_reason": reason}
            current = out.get(proxy_id)
            if current is None or rank.get(category, 0) > rank.get(current["trust_category"], 0):
                out[proxy_id] = item
        return out

    def counts(self) -> dict:
        with self.Session() as s:
            total = s.scalar(select(func.count(Proxy.id))) or 0
            by_status = dict(s.execute(select(Proxy.status, func.count()).group_by(Proxy.status)).all())
            by_anonymity = dict(
                s.execute(select(Proxy.anonymity, func.count()).group_by(Proxy.anonymity)).all()
            )
            by_protocol = dict(
                s.execute(select(Proxy.protocol, func.count()).group_by(Proxy.protocol)).all()
            )
            tested = s.scalar(select(func.count(Proxy.id)).where(Proxy.last_tested_at.is_not(None))) or 0
            alive = s.scalar(select(func.count(Proxy.id)).where(Proxy.status == "alive")) or 0
            elite = s.scalar(
                select(func.count(Proxy.id)).where(Proxy.status == "alive",
                                                   Proxy.anonymity == "verified_elite")
            ) or 0
            anonymous = s.scalar(
                select(func.count(Proxy.id)).where(Proxy.status == "alive",
                                                   Proxy.anonymity == "verified_anonymous")
            ) or 0
            transparent = s.scalar(
                select(func.count(Proxy.id)).where(Proxy.anonymity == "transparent")
            ) or 0
            avg_latency = s.scalar(
                select(func.avg(Proxy.latency_ms_median)).where(Proxy.status == "alive")
            )
            avg_stability = s.scalar(
                select(func.avg(Proxy.stability_pct)).where(Proxy.status == "alive")
            )
            avg_speed = s.scalar(select(func.avg(Proxy.throughput_kbps)).where(Proxy.status == "alive"))
            sources_total = s.scalar(select(func.count(Source.id))) or 0
            sources_ok = s.scalar(select(func.count(Source.id)).where(Source.last_status == "ok")) or 0
            sources_blocked = s.scalar(
                select(func.count(Source.id)).where(Source.last_status.in_(("blocked", "error")))
            ) or 0
            results = s.scalar(select(func.count(TestResult.id))) or 0
            scale_probes = s.scalar(
                select(func.count(TestResult.id)).where(TestResult.kind == "scale_probe")
            ) or 0
            engine_probes = results - scale_probes
            scale_tested = s.scalar(
                select(func.count(func.distinct(TestResult.proxy_id)))
                .where(TestResult.kind == "scale_probe")
            ) or 0
            dead = s.scalar(select(func.count(Proxy.id)).where(Proxy.status == "dead")) or 0
            trust = dict(s.execute(
                select(Proxy.source_trust_status, func.count()).group_by(Proxy.source_trust_status)
            ).all())
            avg_trust = s.scalar(select(func.avg(Source.trust_score)))
            return {
                "candidates_total": total,
                "tested": tested,
                "by_status": by_status,
                "by_anonymity": by_anonymity,
                "by_protocol": by_protocol,
                "alive": alive,
                "privacy_passed": elite + anonymous,
                "elite": elite,
                "anonymous": anonymous,
                "transparent": transparent,
                "avg_latency_ms": round(avg_latency, 1) if avg_latency else None,
                "avg_stability_pct": round(avg_stability, 1) if avg_stability else None,
                "avg_throughput_kbps": round(avg_speed, 1) if avg_speed else None,
                "sources_total": sources_total,
                "sources_ok": sources_ok,
                "sources_failed_or_blocked": sources_blocked,
                "test_result_rows": results,
                "engine_probes": engine_probes,
                "scale_probes": scale_probes,
                "scale_tested": scale_tested,
                "verified_alive": alive,
                "verified_dead": dead,
                "trust_settled": trust.get("settled", 0),
                "trust_pending": trust.get("pending", 0),
                "trust_excluded": trust.get("excluded", 0),
                "avg_source_trust_score": round(avg_trust, 1) if avg_trust else None,
                # No dead verdicts means no denominator: report None rather than a
                # flattering 100%, which is what 0 dead would otherwise produce.
                "success_rate_pct": round(alive / (alive + dead) * 100, 2) if (alive + dead) else None,
            }

    def elite_rows(self, limit: int = 5000, filters: Optional[dict] = None) -> List[dict]:
        filters = filters or {}
        with self.Session() as s:
            stmt = select(Proxy).where(Proxy.status == "alive")
            if filters.get("elite_only", True):
                stmt = stmt.where(Proxy.anonymity == "verified_elite",
                                  Proxy.source_trust_status == "settled")
            if filters.get("protocol"):
                stmt = stmt.where(Proxy.protocol == filters["protocol"])
            if filters.get("country"):
                stmt = stmt.where(Proxy.country == filters["country"])
            if filters.get("asn"):
                stmt = stmt.where(Proxy.asn == filters["asn"])
            if filters.get("provider"):
                stmt = stmt.where(Proxy.provider_key == filters["provider"])
            if filters.get("network_type"):
                stmt = stmt.where(Proxy.network_type == filters["network_type"])
            if filters.get("min_score") is not None:
                stmt = stmt.where(Proxy.score >= float(filters["min_score"]))
            if filters.get("max_latency") is not None:
                stmt = stmt.where(Proxy.latency_ms_median <= float(filters["max_latency"]))
            if filters.get("min_stability") is not None:
                stmt = stmt.where(Proxy.stability_pct >= float(filters["min_stability"]))
            stmt = stmt.order_by(Proxy.score.desc()).limit(limit)
            proxies = list(s.scalars(stmt))
            reasons = self._trust_reasons(s, [p.id for p in proxies])
            out = []
            for p in proxies:
                info = reasons.get(p.id, {})
                out.append({
                    "address": p.address, "protocol": p.protocol, "host": p.host, "port": p.port,
                    "country": p.country, "asn": p.asn, "asn_org": p.asn_org,
                    "provider": p.provider_key, "network_type": p.network_type,
                    "anonymity": p.anonymity, "score": round(p.score, 1),
                    "latency_ms_median": p.latency_ms_median, "latency_ms_p95": p.latency_ms_p95,
                    "stability_pct": p.stability_pct, "throughput_kbps": p.throughput_kbps,
                    "exit_ip": p.exit_ip, "last_tested_at": _iso(p.last_tested_at),
                    "first_seen_at": _iso(p.first_seen_at), "has_auth": p.has_auth,
                    "trust_category": info.get("trust_category", p.source_trust_status),
                    "trust_source": info.get("trust_source", "unknown"),
                    "trust_reason": info.get("trust_reason",
                                             "source trust not settled: this row may not be used"),
                    "source_trust_score": info.get("source_trust_score",
                                                   round(p.source_trust_score, 1)),
                })
            return out

    def source_breakdown(self) -> List[dict]:
        with self.Session() as s:
            rows = s.execute(
                select(Source.key, Source.name, Source.kind, Source.license, Source.license_status,
                       Source.enabled, Source.last_status, Source.candidates_seen,
                       func.count(ProxySource.id), Source.last_error, Source.url,
                       Source.trust_category, Source.trust_score, Source.review_note)
                .outerjoin(ProxySource, ProxySource.source_id == Source.id)
                .group_by(Source.id)
                .order_by(Source.key)
            ).all()
            return [
                {"key": r[0], "name": r[1], "kind": r[2], "license": r[3], "license_status": r[4],
                 "enabled": bool(r[5]), "last_status": r[6], "candidates_seen": r[7],
                 "unique_contributed": r[8], "last_error": r[9], "url": r[10],
                 "trust_category": r[11], "trust_score": r[12], "review_note": r[13]}
                for r in rows
            ]

    def candidate_rows(self, limit: int = 1000000) -> List[dict]:
        with self.Session() as s:
            rows = s.scalars(select(Proxy).order_by(Proxy.id).limit(limit)).all()
            return [
                {"address": p.address, "protocol": p.protocol, "status": p.status,
                 "anonymity": p.anonymity, "score": round(p.score, 1),
                 "latency_ms_median": p.latency_ms_median, "stability_pct": p.stability_pct,
                 "country": p.country, "asn": p.asn, "provider": p.provider_key,
                 "first_seen_at": _iso(p.first_seen_at), "last_tested_at": _iso(p.last_tested_at)}
                for p in rows
            ]

    def rows_by_source(self, source_key: str, limit: int = 100000) -> List[dict]:
        with self.Session() as s:
            stmt = (select(Proxy)
                    .join(ProxySource, ProxySource.proxy_id == Proxy.id)
                    .join(Source, Source.id == ProxySource.source_id)
                    .where(Source.key == source_key)
                    .order_by(Proxy.score.desc())
                    .limit(limit))
            return [
                {"address": p.address, "protocol": p.protocol, "status": p.status,
                 "anonymity": p.anonymity, "score": round(p.score, 1)}
                for p in s.scalars(stmt)
            ]

    def due_for_revalidation(self, now: Optional[dt.datetime] = None) -> int:
        now_s = _iso(now or utcnow())
        with self.Session() as s:
            return s.scalar(
                select(func.count(Proxy.id)).where(
                    (Proxy.next_eligible_at.is_(None)) | (Proxy.next_eligible_at <= now_s)
                )
            ) or 0

    def credentials_for(self, address: str) -> Optional[dict]:
        with self.Session() as s:
            row = s.scalar(select(Proxy).where(Proxy.address == address))
            if row is None or not row.username_enc:
                return None
            return {"username_enc": row.username_enc, "password_enc": row.password_enc}

    # ------------------------------------------------------------- trust
    def recompute_proxy_trust(self) -> dict:
        """Derive each proxy's source-trust state from its sources.

        settled  - at least one source whose category permits use
        pending  - only sources that still need a licence review
        excluded - every source is in the excluded class
        """
        settled_sql = """
            (SELECT MAX(s.trust_score) FROM proxy_sources ps
               JOIN sources s ON s.id = ps.source_id
              WHERE ps.proxy_id = proxies.id
                AND s.trust_category IN ('licensed_trusted','public_open'))
        """
        any_settled = """
            EXISTS(SELECT 1 FROM proxy_sources ps JOIN sources s ON s.id = ps.source_id
                    WHERE ps.proxy_id = proxies.id
                      AND s.trust_category IN ('licensed_trusted','public_open'))
        """
        any_pending = """
            EXISTS(SELECT 1 FROM proxy_sources ps JOIN sources s ON s.id = ps.source_id
                    WHERE ps.proxy_id = proxies.id AND s.trust_category = 'review_required')
        """
        with self.engine.begin() as conn:
            conn.exec_driver_sql(
                "UPDATE proxies SET source_trust_score = COALESCE(%s, 0),"
                " source_trust_status = CASE WHEN %s THEN 'settled'"
                " WHEN %s THEN 'pending' ELSE 'excluded' END" % (settled_sql, any_settled, any_pending)
            )
        with self.Session() as s:
            rows = dict(s.execute(
                select(Proxy.source_trust_status, func.count()).group_by(Proxy.source_trust_status)
            ).all())
        return rows

    def pending_review_rows(self, limit: int = 5000) -> List[dict]:
        with self.Session() as s:
            stmt = (select(Proxy)
                    .where(Proxy.source_trust_status == "pending")
                    .order_by(Proxy.score.desc())
                    .limit(limit))
            proxies = list(s.scalars(stmt))
            reasons = self._trust_reasons(s, [p.id for p in proxies])
            out = []
            for p in proxies:
                info = reasons.get(p.id, {})
                out.append({
                    "address": p.address, "protocol": p.protocol, "status": p.status,
                    "anonymity": p.anonymity, "technical_score": round(p.score, 1),
                    "source_trust_score": info.get("source_trust_score",
                                                   round(p.source_trust_score, 1)),
                    "trust_category": info.get("trust_category", p.source_trust_status),
                    "trust_source": info.get("trust_source", "unknown"),
                    "trust_reason": info.get(
                        "trust_reason",
                        "source trust not settled: this row may not be used until it is"),
                    "latency_ms_median": p.latency_ms_median, "stability_pct": p.stability_pct,
                    "last_tested_at": _iso(p.last_tested_at)})
            return out

    def trust_breakdown(self) -> Dict[str, int]:
        with self.Session() as s:
            return dict(s.execute(
                select(Proxy.source_trust_status, func.count()).group_by(Proxy.source_trust_status)
            ).all())
