"""Deduplication across sources."""
from __future__ import annotations

from core.address import Blocklist
from core.deduplication import DeduplicationEngine, dedupe_lines


def test_duplicates_merge_and_keep_every_source():
    engine = DeduplicationEngine()
    engine.add("8.8.8.8:8080", "list_a")
    engine.add("http://8.8.8.8:8080", "list_b")   # same endpoint, other form
    engine.add("socks5://8.8.8.8:8080", "list_c")  # same endpoint, other protocol
    assert len(engine) == 1
    only = engine.unique_candidates[0]
    assert sorted(only.sources) == ["list_a", "list_b", "list_c"]
    assert engine.stats.duplicates_within_batch == 2
    assert engine.stats.cross_source_merges == 2


def test_invalid_lines_counted_with_reasons():
    engine = DeduplicationEngine()
    engine.add("8.8.8.8:8080", "list_a")
    engine.add("not-an-ip:8080", "list_a")
    engine.add("10.0.0.1:80", "list_a")
    engine.add("", "list_a")
    assert engine.stats.accepted == 1
    assert engine.stats.rejected == 3
    assert engine.stats.rejections_by_code["INVALID_IP"] == 1
    assert engine.stats.rejections_by_code["BLOCKED_RANGE"] == 1


def test_dedupe_lines_helper():
    unique, stats = dedupe_lines(["1.1.1.1:80", "1.1.1.1:80", "2.2.2.2:81"], "s")
    assert stats.received == 3
    assert len(unique) == 2
    assert stats.unique == 2


def test_blocklist_applies_during_dedupe():
    unique, stats = dedupe_lines(["192.168.0.5:8080", "9.9.9.9:8080"], "s",
                                 blocklist=Blocklist(cidrs=["192.168.0.0/16"]))
    assert len(unique) == 1
    assert stats.rejections_by_code == {"BLOCKED_RANGE": 1}
