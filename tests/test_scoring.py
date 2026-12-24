"""Scoring and Elite classification."""
from __future__ import annotations

from config.settings import Thresholds, Weights
from core.scoring_engine import Metrics, ScoringEngine


def engine(**kwargs) -> ScoringEngine:
    return ScoringEngine(Weights(**kwargs) if kwargs else Weights(), Thresholds())


def test_weights_sum_to_one_hundred():
    assert Weights().total() == 100.0


def test_perfect_metrics_score_one_hundred():
    metrics = Metrics(latency_ms=100, stability_pct=100, throughput_kbps=3000,
                      anonymity="verified_elite", protocol="socks5", samples=5)
    breakdown = engine().score(metrics)
    assert breakdown.total == 100.0


def test_latency_is_capped_and_floored():
    e = engine()
    assert e.latency_component(50) == e.weights.latency
    assert e.latency_component(99999) == 0.0
    mid = e.latency_component((e.thresholds.latency_full_ms + e.thresholds.latency_zero_ms) / 2)
    assert 0 < mid < e.weights.latency


def test_transparent_proxy_gets_no_privacy_points():
    assert engine().privacy_component("transparent") == 0.0


def test_elite_requires_every_gate():
    e = engine()
    good = Metrics(latency_ms=300, stability_pct=95, throughput_kbps=1200,
                   anonymity="verified_elite", protocol="socks5", samples=5)
    assert e.is_elite(good, e.score(good))

    # anonymity gate
    anon = Metrics(latency_ms=300, stability_pct=95, throughput_kbps=1200,
                   anonymity="verified_anonymous", protocol="socks5", samples=5)
    assert not e.is_elite(anon, e.score(anon))

    # sample gate
    few = Metrics(latency_ms=300, stability_pct=95, throughput_kbps=1200,
                  anonymity="verified_elite", protocol="socks5", samples=1)
    assert not e.is_elite(few, e.score(few))

    # latency gate
    slow = Metrics(latency_ms=4000, stability_pct=95, throughput_kbps=1200,
                   anonymity="verified_elite", protocol="socks5", samples=5)
    assert not e.is_elite(slow, e.score(slow))

    # stability gate
    flaky = Metrics(latency_ms=300, stability_pct=60, throughput_kbps=1200,
                    anonymity="verified_elite", protocol="socks5", samples=5)
    assert not e.is_elite(flaky, e.score(flaky))


def test_weights_can_be_overridden_from_yaml(tmp_path):
    from config.settings import Settings

    weights_file = tmp_path / "weights.yaml"
    weights_file.write_text(
        "weights:\n  latency: 50\n  stability: 20\n  throughput: 10\n  privacy: 15\n  protocol: 5\n",
        encoding="utf-8",
    )
    loaded = Settings.load({"ELITE_WEIGHTS_FILE": str(weights_file)})
    assert loaded.weights.latency == 50.0
    assert loaded.weights.total() == 100.0
