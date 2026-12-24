"""Throughput test (spec section 6E): bounded transfer from our own endpoint."""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Dict, Optional

from testing.proxy_client import probe


@dataclass
class ThroughputOutcome:
    kbps: Optional[float] = None
    bytes_received: int = 0
    duration_ms: Optional[float] = None
    success: bool = False
    error_code: Optional[str] = None


async def throughput_test(proxy, endpoint: str, size_bytes: int = 262144,
                          timeout: float = 20.0, connect_timeout: float = 8.0,
                          headers: Optional[Dict[str, str]] = None) -> ThroughputOutcome:
    url = f"{endpoint.rstrip('/')}/bytes?n={int(size_bytes)}"
    started = time.perf_counter()
    res = await probe(proxy, url, timeout=timeout, connect_timeout=connect_timeout,
                      max_body=size_bytes, extra_headers=headers)
    elapsed = time.perf_counter() - started
    outcome = ThroughputOutcome(bytes_received=len(res.body),
                                duration_ms=round(elapsed * 1000.0, 1),
                                error_code=res.error_code)
    if not res.ok or not res.body:
        return outcome
    # kbit/s over the whole request, which is the honest end-to-end number
    outcome.kbps = round((len(res.body) * 8 / 1000.0) / max(elapsed, 0.001), 1)
    outcome.success = True
    return outcome
