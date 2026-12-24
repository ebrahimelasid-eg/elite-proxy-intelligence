"""Source trust scoring and the separate Elite gate."""
from __future__ import annotations

import datetime as dt

from config.settings import Settings
from core.scoring_engine import Metrics, ScoringEngine
from core.trust_engine import SourceTrustEngine
from database.repository import Repository


def engine(tmp_path):
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "sources:\n"
        "  licensed:\n    category: licensed_trusted\n    terms: explicit_permission\n"
        "    permission_verified: true\n"
        "  open:\n    category: public_open\n    terms: explicit_permission\n"
        "    permission_verified: false\n"
        "  restricted:\n    category: review_required\n    terms: restricted\n"
        "    permission_verified: false\n"
        "  stolen:\n    category: excluded\n    terms: none\n    permission_verified: false\n",
        encoding="utf-8",
    )
    return SourceTrustEngine(policy)


def test_categories_and_ordering(tmp_path):
    e = engine(tmp_path)
    now = dt.datetime(2026, 12, 24, tzinfo=dt.timezone.utc)
    licensed = e.evaluate("licensed", "2026-12-23T00:00:00Z", "ok", 100, now)
    open_source = e.evaluate("open", "2026-12-23T00:00:00Z", "ok", 100, now)
    restricted = e.evaluate("restricted", "2026-12-23T00:00:00Z", "ok", 100, now)
    stolen = e.evaluate("stolen", "2026-12-23T00:00:00Z", "ok", 100, now)
    assert licensed.category == "licensed_trusted" and licensed.settled
    assert open_source.category == "public_open" and open_source.settled
    assert restricted.category == "review_required" and not restricted.settled
    assert stolen.category == "excluded" and stolen.score == 0.0
    assert licensed.score > open_source.score > restricted.score


def test_unknown_source_is_pending_review(tmp_path):
    e = engine(tmp_path)
    finding = e.evaluate("never-heard-of-it", None, "never", 0)
    assert finding.category == "review_required"
    assert not finding.settled


def test_stale_source_scores_lower(tmp_path):
    e = engine(tmp_path)
    now = dt.datetime(2026, 12, 24, tzinfo=dt.timezone.utc)
    fresh = e.evaluate("licensed", "2026-12-23T00:00:00Z", "ok", 10, now)
    stale = e.evaluate("licensed", "2026-06-01T00:00:00Z", "ok", 10, now)
    assert fresh.score > stale.score


def test_elite_requires_settled_source_trust():
    scoring = ScoringEngine()
    metrics = Metrics(latency_ms=300, stability_pct=95, throughput_kbps=1500,
                      anonymity="verified_elite", protocol="socks5", samples=5)
    breakdown = scoring.score(metrics)
    assert scoring.is_elite(metrics, breakdown, source_trust_status="settled")
    assert not scoring.is_elite(metrics, breakdown, source_trust_status="pending")


def test_proxy_trust_derived_from_its_sources(tmp_path):
    repo = Repository(tmp_path / "t.sqlite")
    repo.create_all()
    settled = repo.upsert_source({"key": "s_ok", "name": "ok", "kind": "github_list",
                                  "trust_category": "public_open", "trust_score": 80.0})
    pending = repo.upsert_source({"key": "s_rev", "name": "review", "kind": "github_list",
                                  "trust_category": "review_required", "trust_score": 30.0})
    rows = [("8.8.8.8:8080", "http", "8.8.8.8", 8080, None, None, ["s_ok"], "a"),
            ("1.1.1.1:1080", "socks5", "1.1.1.1", 1080, None, None, ["s_rev"], "b"),
            ("9.9.9.9:3128", "http", "9.9.9.9", 3128, None, None, ["s_ok", "s_rev"], "c")]
    repo.import_candidates(rows, {"s_ok": settled, "s_rev": pending})
    assert repo.recompute_proxy_trust() == {"settled": 2, "pending": 1}
    pending_rows = repo.pending_review_rows()
    assert [r["address"] for r in pending_rows] == ["1.1.1.1:1080"]
    repo.close()
