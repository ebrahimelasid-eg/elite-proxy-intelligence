"""Scoring and classification (spec section 7 - weights PROVISIONAL, see below).

TODO(spec section 7): the message with the user's own weights never arrived.
``config/weights.yaml`` carries the provisional values and overrides them
without a code change.  Every component is bounded and documented so the total
is explainable line by line, which is what matters for an honest number.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from config.settings import Thresholds, Weights

PROTOCOL_POINTS = {"socks5": 1.0, "socks4a": 0.9, "socks4": 0.8, "https": 0.85, "http": 0.6,
                   "unknown": 0.2}
PRIVACY_POINTS = {"verified_elite": 1.0, "verified_anonymous": 0.7, "privacy_unknown": 0.2,
                  "transparent": 0.0}


@dataclass
class Metrics:
    latency_ms: Optional[float] = None
    stability_pct: Optional[float] = None
    throughput_kbps: Optional[float] = None
    anonymity: str = "privacy_unknown"
    protocol: str = "unknown"
    samples: int = 0


@dataclass
class ScoreBreakdown:
    total: float
    latency: float
    stability: float
    throughput: float
    privacy: float
    protocol: float

    def as_dict(self) -> dict:
        return {
            "total": round(self.total, 1), "latency": round(self.latency, 1),
            "stability": round(self.stability, 1), "throughput": round(self.throughput, 1),
            "privacy": round(self.privacy, 1), "protocol": round(self.protocol, 1),
        }


class ScoringEngine:
    def __init__(self, weights: Optional[Weights] = None, thresholds: Optional[Thresholds] = None):
        self.weights = weights or Weights()
        self.thresholds = thresholds or Thresholds()

    # ------------------------------------------------------------ components
    def latency_component(self, latency_ms: Optional[float]) -> float:
        if latency_ms is None:
            return 0.0
        full, zero = self.thresholds.latency_full_ms, self.thresholds.latency_zero_ms
        if latency_ms <= full:
            return self.weights.latency
        if latency_ms >= zero:
            return 0.0
        ratio = (zero - latency_ms) / (zero - full)
        return self.weights.latency * ratio

    def stability_component(self, stability_pct: Optional[float]) -> float:
        if stability_pct is None:
            return 0.0
        return self.weights.stability * max(0.0, min(1.0, stability_pct / 100.0))

    def throughput_component(self, kbps: Optional[float]) -> float:
        if not kbps:
            return 0.0
        ratio = min(1.0, kbps / self.thresholds.throughput_full_kbps)
        return self.weights.throughput * ratio

    def privacy_component(self, anonymity: str) -> float:
        return self.weights.privacy * PRIVACY_POINTS.get(anonymity, 0.0)

    def protocol_component(self, protocol: str) -> float:
        return self.weights.protocol * PROTOCOL_POINTS.get(protocol, 0.2)

    # ----------------------------------------------------------------- total
    def score(self, metrics: Metrics) -> ScoreBreakdown:
        breakdown = ScoreBreakdown(
            total=0.0,
            latency=self.latency_component(metrics.latency_ms),
            stability=self.stability_component(metrics.stability_pct),
            throughput=self.throughput_component(metrics.throughput_kbps),
            privacy=self.privacy_component(metrics.anonymity),
            protocol=self.protocol_component(metrics.protocol),
        )
        breakdown.total = (breakdown.latency + breakdown.stability + breakdown.throughput
                           + breakdown.privacy + breakdown.protocol)
        return breakdown

    # ----------------------------------------------------------- classifier
    def is_elite(self, metrics: Metrics, breakdown: ScoreBreakdown,
                 source_trust_status: str = "settled") -> bool:
        """All gates must pass; a single missing test keeps a proxy out of Elite.

        The source-trust gate is separate on purpose: a technically perfect
        proxy whose source question is unresolved is not Elite.
        """
        t = self.thresholds
        if source_trust_status != "settled":
            return False
        if metrics.anonymity != "verified_elite":
            return False
        if metrics.samples < t.elite_min_samples:
            return False
        if breakdown.total < t.elite_min_score:
            return False
        if metrics.latency_ms is None or metrics.latency_ms > t.elite_max_latency_ms:
            return False
        if metrics.stability_pct is None or metrics.stability_pct < t.elite_min_stability_pct:
            return False
        return True
