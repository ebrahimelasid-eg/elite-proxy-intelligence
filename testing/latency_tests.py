"""Latency test (spec section 6C): several samples, mean/median/P95, outliers
excluded from the indicators but kept in the raw data."""
from __future__ import annotations

import math
import statistics
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from testing.proxy_client import probe


@dataclass
class LatencyOutcome:
    samples_ms: List[float] = field(default_factory=list)
    raw_samples_ms: List[float] = field(default_factory=list)
    mean_ms: Optional[float] = None
    median_ms: Optional[float] = None
    p95_ms: Optional[float] = None
    excluded: int = 0
    success: bool = False


def percentile(values: List[float], pct: float) -> Optional[float]:
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = max(0, math.ceil(pct / 100.0 * len(ordered)) - 1)
    return ordered[min(rank, len(ordered) - 1)]


def exclude_outliers(values: List[float]) -> List[float]:
    """IQR rule; keeps the raw list untouched for the record."""
    if len(values) < 4:
        return list(values)
    ordered = sorted(values)
    q1 = percentile(ordered, 25)
    q3 = percentile(ordered, 75)
    iqr = q3 - q1
    low, high = q1 - 1.5 * iqr, q3 + 1.5 * iqr
    return [v for v in values if low <= v <= high]


async def latency_test(proxy, endpoint: str, samples: int = 5, timeout: float = 12.0,
                       connect_timeout: float = 8.0,
                       headers: Optional[Dict[str, str]] = None) -> LatencyOutcome:
    outcome = LatencyOutcome()
    url = f"{endpoint.rstrip('/')}/ip"
    for _ in range(max(1, samples)):
        res = await probe(proxy, url, timeout=timeout, connect_timeout=connect_timeout,
                          extra_headers=headers)
        if not res.ok:
            continue
        value = res.total_ms
        outcome.raw_samples_ms.append(round(value, 1))
        outcome.samples_ms.append(value)
    if not outcome.samples_ms:
        return outcome
    cleaned = exclude_outliers(outcome.samples_ms)
    outcome.excluded = len(outcome.samples_ms) - len(cleaned)
    outcome.mean_ms = round(statistics.fmean(cleaned), 1)
    outcome.median_ms = round(statistics.median(cleaned), 1)
    outcome.p95_ms = round(percentile(cleaned, 95) or 0.0, 1)
    outcome.success = True
    return outcome
