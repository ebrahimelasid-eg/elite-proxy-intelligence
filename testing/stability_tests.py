"""Stability test (spec section 6D): repeated connections over a window."""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from testing.proxy_client import probe


@dataclass
class StabilityOutcome:
    rounds: int = 0
    successes: int = 0
    failures: int = 0
    stability_pct: float = 0.0
    error_codes: List[str] = field(default_factory=list)
    success: bool = False


async def stability_test(proxy, endpoint: str, rounds: int = 3, interval_s: float = 2.0,
                         timeout: float = 12.0, connect_timeout: float = 8.0,
                         headers: Optional[Dict[str, str]] = None) -> StabilityOutcome:
    outcome = StabilityOutcome()
    url = f"{endpoint.rstrip('/')}/ip"
    for index in range(max(1, rounds)):
        if index and interval_s > 0:
            await asyncio.sleep(interval_s)
        res = await probe(proxy, url, timeout=timeout, connect_timeout=connect_timeout,
                          extra_headers=headers)
        outcome.rounds += 1
        if res.ok:
            outcome.successes += 1
        else:
            outcome.failures += 1
            if res.error_code:
                outcome.error_codes.append(res.error_code)
    outcome.stability_pct = round(outcome.successes / outcome.rounds * 100.0, 1) if outcome.rounds else 0.0
    outcome.success = outcome.successes > 0
    return outcome
