"""Connection and protocol tests (spec section 6A and 6B)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional

from testing.proxy_client import ProbeResult, probe

PROTOCOL_PROBE_ORDER = ("http", "socks5", "socks4", "https")


@dataclass
class ConnectionOutcome:
    success: bool
    result: ProbeResult
    error_code: Optional[str] = None


async def connection_test(proxy, endpoint: str, timeout: float = 12.0,
                          connect_timeout: float = 8.0) -> ConnectionOutcome:
    res = await probe(proxy, f"{endpoint.rstrip('/')}/ip", timeout=timeout,
                      connect_timeout=connect_timeout)
    return ConnectionOutcome(success=res.ok, result=res, error_code=res.error_code)


async def protocol_test(proxy, endpoint: str, timeout: float = 12.0,
                        connect_timeout: float = 8.0, declared: Optional[str] = None,
                        headers: Optional[Dict[str, str]] = None):
    """Try the declared protocol, then the alternatives, and report what worked.

    Returns ``(working_protocol, ProbeResult)`` or ``(None, last_result)``.
    The list file's filename is a hint, not evidence - this is the test that
    establishes the real protocol.
    """
    order: List[str] = []
    if declared and declared != "unknown":
        order.append(declared)
    for candidate in PROTOCOL_PROBE_ORDER:
        if candidate not in order:
            order.append(candidate)
    last = None
    for proto in order:
        attempt = type(proxy)(protocol=proto, host=proxy.host, port=proxy.port,
                              username=proxy.username, password=proxy.password)
        res = await probe(attempt, f"{endpoint.rstrip('/')}/ip", timeout=timeout,
                          connect_timeout=connect_timeout, extra_headers=headers)
        last = res
        if res.ok:
            return proto, res
        # an auth failure or a refused connect will not change with another
        # protocol, but a SOCKS/PROXY error might, so keep trying.
    return None, last
