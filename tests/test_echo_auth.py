"""The echo endpoint's shared secret must reach it on every probe."""
from __future__ import annotations

from core.address import ProxyAddress
from testing.proxy_client import probe
from tests.fixtures import running_echo, running_http_proxy


async def test_probe_sends_the_secret_header():
    async with running_echo() as (echo, app), running_http_proxy() as proxy:
        addr = ProxyAddress("http", proxy.host, proxy.port)
        result = await probe(addr, f"{echo.url}/ip", timeout=10, connect_timeout=5,
                             extra_headers={"X-Elite-Key": "test-secret"})
        assert result.ok
        seen = app.requests[-1]["headers"]
        assert any(k.lower() == "x-elite-key" and v == "test-secret" for k, v in seen.items())


async def test_probe_without_secret_sends_no_key():
    async with running_echo() as (echo, app), running_http_proxy() as proxy:
        addr = ProxyAddress("http", proxy.host, proxy.port)
        await probe(addr, f"{echo.url}/ip", timeout=10, connect_timeout=5)
        seen = {k.lower() for k in app.requests[-1]["headers"]}
        assert "x-elite-key" not in seen
