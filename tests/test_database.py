"""Database: bulk import, dedupe in the database, state history, sharding."""
from __future__ import annotations

import datetime as dt

from database.repository import Repository, hash_key


def make_repo(tmp_path) -> Repository:
    repo = Repository(tmp_path / "test.sqlite")
    repo.create_all()
    return repo


def row(address, protocol="http", sources=("s1",), user=None, pwd=None):
    host, port = address.split(":")
    return (address, protocol, host, int(port), user, pwd, list(sources), address)


def test_schema_and_counts(tmp_path):
    repo = make_repo(tmp_path)
    sid = repo.upsert_source({"key": "s1", "name": "S1", "kind": "github_list"})
    outcome = repo.import_candidates([row("8.8.8.8:8080")], {"s1": sid})
    assert outcome == {"inserted": 1, "updated": 0, "source_links": 1}
    counts = repo.counts()
    assert counts["candidates_total"] == 1
    assert counts["by_status"]["new"] == 1
    repo.close()


def test_second_import_updates_and_links_second_source(tmp_path):
    repo = make_repo(tmp_path)
    s1 = repo.upsert_source({"key": "s1", "name": "S1", "kind": "github_list"})
    s2 = repo.upsert_source({"key": "s2", "name": "S2", "kind": "github_list"})
    repo.import_candidates([row("8.8.8.8:8080", sources=("s1",))], {"s1": s1})
    outcome = repo.import_candidates([row("8.8.8.8:8080", sources=("s2",))], {"s2": s2})
    assert outcome["inserted"] == 0
    assert outcome["updated"] == 1
    breakdown = {r["key"]: r for r in repo.source_breakdown()}
    assert breakdown["s1"]["unique_contributed"] == 1
    assert breakdown["s2"]["unique_contributed"] == 1
    repo.close()


def test_state_change_history_is_kept(tmp_path):
    repo = make_repo(tmp_path)
    sid = repo.upsert_source({"key": "s1", "name": "S1", "kind": "github_list"})
    repo.import_candidates([row("8.8.8.8:8080")], {"s1": sid})
    candidate = repo.next_candidates(10)[0]
    prev = repo.apply_outcome(candidate["id"], {"status": "alive"}, reason="test passed")
    assert prev == "new"
    prev = repo.apply_outcome(candidate["id"], {"status": "dead"}, reason="test failed")
    assert prev == "alive"
    from database.models import StateChange
    from sqlalchemy import select
    with repo.Session() as s:
        changes = s.scalars(select(StateChange).order_by(StateChange.id)).all()
    assert [(c.from_status, c.to_status) for c in changes] == [("new", "alive"), ("alive", "dead")]
    repo.close()


def test_sharding_partitions_disjointly(tmp_path):
    repo = make_repo(tmp_path)
    sid = repo.upsert_source({"key": "s1", "name": "S1", "kind": "github_list"})
    rows = [row(f"9.9.9.{i}:8080") for i in range(1, 41)]
    repo.import_candidates(rows, {"s1": sid})
    shards = []
    for index in range(4):
        got = repo.next_candidates(100, shard_index=index, shard_count=4)
        shards.append({r["id"] for r in got})
    assert sum(len(s) for s in shards) == 40
    for i in range(4):
        for j in range(i + 1, 4):
            assert not (shards[i] & shards[j])


def test_checkpoint_roundtrip(tmp_path):
    repo = make_repo(tmp_path)
    assert repo.shard_checkpoint("run1", 0) is None
    repo.save_shard_checkpoint("run1", 0, cursor_id=123, done_count=45)
    assert repo.shard_checkpoint("run1", 0)["cursor_id"] == 123
    repo.save_shard_checkpoint("run1", 0, cursor_id=200, done_count=80)
    assert repo.shard_checkpoint("run1", 0)["done_count"] == 80
    repo.close()


def test_next_eligible_respected(tmp_path):
    repo = make_repo(tmp_path)
    sid = repo.upsert_source({"key": "s1", "name": "S1", "kind": "github_list"})
    repo.import_candidates([row("8.8.8.8:8080")], {"s1": sid})
    candidate = repo.next_candidates(10)[0]
    repo.apply_outcome(candidate["id"], {
        "next_eligible_at": dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=5)
    })
    assert repo.next_candidates(10) == []
    assert repo.due_for_revalidation() == 0
    repo.close()


def test_hash_key_is_stable():
    assert hash_key("8.8.8.8:8080") == hash_key("8.8.8.8:8080")
    assert hash_key("8.8.8.8:8080") != hash_key("8.8.8.8:8081")
