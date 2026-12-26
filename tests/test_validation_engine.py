"""End-to-end validation: a working local proxy, a dead one, real results."""
from __future__ import annotations

import asyncio

import pytest

from config.settings import Settings
from core.validation_engine import ValidationEngine
from database.repository import Repository
from tests.fixtures import running_echo, running_http_proxy


def seed(repo: Repository, entries):
    sid = repo.upsert_source({"key": "seed", "name": "seed", "kind": "file"})
    rows = []
    for address, protocol in entries:
        host, port = address.split(":")
        rows.append((address, protocol, host, int(port), None, None, ["seed"], address))
    repo.import_candidates(rows, {"seed": sid})


async def test_engine_marks_alive_and_dead_with_real_probes(tmp_path):
    async with running_echo() as (echo, _app), running_http_proxy() as proxy:
        settings = Settings()
        settings.db_path = tmp_path / "v.sqlite"
        settings.docs_data_dir = tmp_path / "docs"
        settings.probe.local_echo_url = echo.url
        settings.probe.echo_base_url = ""
        settings.probe.latency_samples = 2
        settings.probe.stability_rounds = 2
        settings.probe.stability_interval_s = 0
        settings.engine.concurrency = 4

        repo = Repository(settings.db_path)
        repo.create_all()
        seed(repo, [(f"{proxy.host}:{proxy.port}", "http"), ("127.0.0.1:9", "http")])

        engine = ValidationEngine(repo, settings)
        result = await engine.run("test-run", limit=0, shard_index=0, shard_count=1)

        assert result["tested"] == 2
        assert result["passed"] == 1
        assert result["failed"] == 1
        counts = repo.counts()
        assert counts["alive"] == 1
        assert counts["tested"] == 2
        # a proxy that exits from our own IP is transparent, never Elite
        assert counts["by_anonymity"]["transparent"] == 1
        assert counts["elite"] == 0

        rows = repo.elite_rows(limit=10, filters={"elite_only": False})
        assert len(rows) == 1
        assert rows[0]["latency_ms_median"] is not None
        assert rows[0]["score"] > 0

        from sqlalchemy import func, select
        from database.models import TestResult
        with repo.Session() as s:
            kinds = dict(s.execute(select(TestResult.kind, func.count()).group_by(TestResult.kind)).all())
        assert set(kinds) >= {"connection", "protocol", "latency", "stability", "throughput", "privacy"}
        repo.close()


async def test_engine_resumes_from_checkpoint(tmp_path):
    async with running_echo() as (echo, _app), running_http_proxy() as proxy:
        settings = Settings()
        settings.db_path = tmp_path / "v2.sqlite"
        settings.docs_data_dir = tmp_path / "docs"
        settings.probe.local_echo_url = echo.url
        settings.probe.echo_base_url = ""
        settings.probe.latency_samples = 1
        settings.probe.stability_rounds = 1
        settings.probe.stability_interval_s = 0
        settings.engine.concurrency = 2
        settings.engine.batch_size = 10

        repo = Repository(settings.db_path)
        repo.create_all()
        seed(repo, [(f"{proxy.host}:{proxy.port}", "http"),
                    ("127.0.0.1:9", "http"), ("127.0.0.1:8", "http"), ("127.0.0.1:7", "http")])

        engine = ValidationEngine(repo, settings)
        await engine.run("resume-run", limit=2, shard_index=0, shard_count=1)
        checkpoint = repo.shard_checkpoint("resume-run", 0)
        assert checkpoint["cursor_id"] > 0
        first_pass = checkpoint["done_count"]
        assert first_pass == 2

        engine2 = ValidationEngine(repo, settings)
        second = await engine2.run("resume-run", limit=0, shard_index=0, shard_count=1)
        assert second["tested"] == 2  # continues past the checkpoint instead of starting over
        repo.close()


async def test_concurrency_limit_is_respected(tmp_path, monkeypatch):
    import core.validation_engine as ve
    from testing.proxy_client import ProbeResult

    state = {"current": 0, "peak": 0}

    async def fake_protocol_test(proxy, endpoint, timeout=12.0, connect_timeout=8.0, declared=None):
        state["current"] += 1
        state["peak"] = max(state["peak"], state["current"])
        await asyncio.sleep(0.05)
        state["current"] -= 1
        return None, ProbeResult(ok=False, error_code="TIMEOUT")

    monkeypatch.setattr(ve, "protocol_test", fake_protocol_test)

    settings = Settings()
    settings.db_path = tmp_path / "c.sqlite"
    settings.docs_data_dir = tmp_path / "docs"
    settings.engine.concurrency = 3
    settings.engine.batch_size = 40
    settings.probe.echo_base_url = "http://127.0.0.1:1"

    repo = Repository(settings.db_path)
    repo.create_all()
    seed(repo, [(f"9.9.9.{i}:8080", "http") for i in range(1, 21)])

    engine = ValidationEngine(repo, settings)
    await engine.run("conc", limit=0, shard_index=0, shard_count=1)
    assert state["peak"] <= 3
    assert engine.stats.tested == 20
    repo.close()


async def test_unfinished_run_applies_no_dead_verdict(tmp_path):
    """A run that does not finish records failures but decides nothing."""
    async with running_echo() as (echo, _app):
        settings = Settings()
        settings.db_path = tmp_path / "v3.sqlite"
        settings.docs_data_dir = tmp_path / "docs"
        settings.probe.local_echo_url = echo.url
        settings.probe.echo_base_url = ""
        settings.probe.latency_samples = 1
        settings.probe.stability_rounds = 1
        settings.probe.stability_interval_s = 0
        settings.engine.concurrency = 2
        settings.engine.batch_size = 10

        repo = Repository(settings.db_path)
        repo.create_all()
        seed(repo, [("127.0.0.1:9", "http")])

        engine = ValidationEngine(repo, settings)
        engine.progress = lambda stats: engine.stop_requested.set()

        result = await engine.run("stopped-run", limit=0, shard_index=0, shard_count=1)

        assert result["complete"] is False
        assert result["failed"] == 1
        assert result["dead_withheld"] == 1
        assert result["dead_applied"] == 0

        counts = repo.counts()
        assert counts["by_status"].get("dead", 0) == 0
        assert counts["by_status"].get("new", 0) == 1

        with repo.Session() as s:
            from database.models import Proxy
            row = s.query(Proxy).one()
            assert row.status == "new"
            assert row.last_error_code is not None
            assert row.consecutive_failures == 1
            assert row.last_tested_at is not None
        repo.close()


async def test_budget_stops_cleanly_and_publishes(tmp_path, monkeypatch):
    """A run that hits its time budget is finished, not failed."""
    import core.validation_engine as ve
    from testing.proxy_client import ProbeResult

    async def slow_failure(proxy, endpoint, timeout=12.0, connect_timeout=8.0, declared=None, **kw):
        await asyncio.sleep(0.05)
        return None, ProbeResult(ok=False, error_code="TIMEOUT")

    monkeypatch.setattr(ve, "protocol_test", slow_failure)

    settings = Settings()
    settings.db_path = tmp_path / "b.sqlite"
    settings.docs_data_dir = tmp_path / "docs"
    settings.engine.concurrency = 2
    settings.engine.batch_size = 2
    settings.probe.echo_base_url = "http://127.0.0.1:1"

    repo = Repository(settings.db_path)
    repo.create_all()
    seed(repo, [(f"9.9.9.{i}:8080", "http") for i in range(1, 21)])

    engine = ValidationEngine(repo, settings)
    result = await engine.run("budget", limit=0, shard_index=0, shard_count=1, budget_seconds=0.15)

    assert result["complete"] is True          # a budget stop is a finish, so it may publish
    assert result["tested"] > 0
    assert result["tested"] < 20               # it stopped early rather than running the lot
    with repo.Session() as s:
        from database.models import TestRun
        run = s.query(TestRun).order_by(TestRun.id.desc()).first()
        assert run.complete is True
        assert "budget" in (run.notes or "")
    repo.close()
