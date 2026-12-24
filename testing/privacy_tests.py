"""Privacy classification (spec section 6F).

Elite is never granted on a hunch.  It requires a completed privacy test
against an endpoint the operator owns, in which:

  * the exit IP differs from the operator's own IP
  * the operator's own IP does not appear in any header the endpoint received
  * the endpoint received no header that leaks the operator's address

Verdicts: verified_elite, verified_anonymous, transparent, privacy_unknown.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Dict, List, Optional

import aiohttp

from testing.proxy_client import probe

LEAK_HEADERS = (
    "x-forwarded-for", "x-real-ip", "forwarded", "via", "client-ip", "x-client-ip",
    "x-originating-ip", "true-client-ip", "x-proxyuser-ip", "x-host", "x-cluster-client-ip",
    "x-remote-ip", "cf-connecting-ip", "x-via", "proxy-agent", "x-forwarded-host",
)
IDENTIFYING_HEADERS = ("x-forwarded-for", "x-real-ip", "forwarded", "client-ip", "via")


@dataclass
class PrivacyOutcome:
    verdict: str = "privacy_unknown"
    exit_ip: Optional[str] = None
    own_ip: Optional[str] = None
    leaked_headers: Dict[str, str] = field(default_factory=dict)
    identifying_headers: Dict[str, str] = field(default_factory=dict)
    success: bool = False
    detail: str = ""


async def fetch_own_ip(endpoint: str, timeout: float = 10.0,
                       secret: str = "") -> Optional[str]:
    url = f"{endpoint.rstrip('/')}/ip"
    headers = {"X-Elite-Key": secret} if secret else {}
    try:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=timeout)) as session:
            async with session.get(url, headers=headers) as resp:
                if resp.status != 200:
                    return None
                data = await resp.json(content_type=None)
                return data.get("ip")
    except (aiohttp.ClientError, ValueError, TimeoutError):
        return None


def classify(own_ip: Optional[str], exit_ip: Optional[str],
             headers: Dict[str, str]) -> PrivacyOutcome:
    outcome = PrivacyOutcome(own_ip=own_ip, exit_ip=exit_ip)
    if not exit_ip or not own_ip:
        outcome.verdict = "privacy_unknown"
        outcome.detail = "endpoint did not report a client IP"
        return outcome

    lowered = {k.lower(): v for k, v in headers.items()}
    for name in LEAK_HEADERS:
        if name in lowered:
            value = lowered[name]
            if name in IDENTIFYING_HEADERS:
                outcome.identifying_headers[name] = value
            if own_ip and own_ip in value:
                outcome.leaked_headers[name] = value

    outcome.success = True
    if own_ip in (exit_ip or ""):
        outcome.verdict = "transparent"
        outcome.detail = "exit IP equals the client IP"
        return outcome
    if outcome.leaked_headers:
        outcome.verdict = "transparent"
        outcome.detail = "client IP present in forwarded headers"
        return outcome
    if outcome.identifying_headers:
        outcome.verdict = "verified_anonymous"
        outcome.detail = "exit IP differs; anonymising headers present but no client IP leak"
        return outcome
    outcome.verdict = "verified_elite"
    outcome.detail = "exit IP differs; no client IP or identifying header observed"
    return outcome


async def privacy_test(proxy, endpoint: str, own_ip: Optional[str],
                       timeout: float = 12.0, connect_timeout: float = 8.0,
                       secret: str = "") -> PrivacyOutcome:
    res = await probe(proxy, f"{endpoint.rstrip('/')}/ip", timeout=timeout,
                      connect_timeout=connect_timeout,
                      extra_headers={"X-Elite-Key": secret} if secret else None)
    if not res.ok:
        outcome = PrivacyOutcome(own_ip=own_ip, detail=f"privacy probe failed: {res.error_code}")
        return outcome
    try:
        payload = json.loads(res.body.decode("utf-8", "replace") or "{}")
    except ValueError:
        return PrivacyOutcome(own_ip=own_ip, detail="endpoint did not return JSON")
    headers = {str(k).lower(): str(v) for k, v in (payload.get("headers") or {}).items()}
    return classify(own_ip, payload.get("ip"), headers)
