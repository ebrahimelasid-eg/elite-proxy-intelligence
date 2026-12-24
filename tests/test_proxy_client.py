"""The proxy client against real local servers."""
from __future__ import annotations

import pytest

from core.address import ProxyAddress
from testing.proxy_client import probe
from tests.fixtures import running_echo, running_http_proxy, running_socks5_proxy


async def test_probe_through_http_proxy():
    async with running_echo() as (echo, _app), running_http_proxy() as proxy:
        addr = ProxyAddress("http", proxy.host, proxy.port)
        result = await probe(addr, f"{echo.url}/ip", timeout=10, connect_timeout=5)
        assert result.ok, result.json()
        assert result.status == 200
        assert result.connect_ms > 0
        assert b"127.0.0.1" in result.body
        assert result.protocol_used == "http"


async def test_probe_through_socks5_proxy():
    async with running_echo() as (echo, _app), running_socks5_proxy() as proxy:
        addr = ProxyAddress("socks5", proxy.host, proxy.port)
        result = await probe(addr, f"{echo.url}/ip", timeout=10, connect_timeout=5)
        assert result.ok, result.json()
        assert b"127.0.0.1" in result.body


async def test_probe_reports_refused_connection():
    addr = ProxyAddress("http", "127.0.0.1", 9)  # discard port, nothing listening
    result = await probe(addr, "http://127.0.0.1:1/ip", timeout=5, connect_timeout=3)
    assert not result.ok
    assert result.error_code in ("CONNECT_REFUSED", "CONNECT_RESET", "TIMEOUT")


async def test_probe_reports_timeout_for_blackholed_endpoint():
    async with running_echo() as (echo, _app), running_http_proxy() as proxy:
        # ask the proxy for a port that never answers
        addr = ProxyAddress("http", proxy.host, proxy.port)
        result = await probe(addr, "http://10.255.255.1:81/ip", timeout=1.5, connect_timeout=1.5)
        assert not result.ok
        assert result.error_code in ("TIMEOUT", "PROXY_CONNECT_FAILED", "CONNECT_RESET")


async def test_throughput_endpoint_returns_requested_bytes():
    async with running_echo() as (echo, _app), running_http_proxy() as proxy:
        addr = ProxyAddress("http", proxy.host, proxy.port)
        result = await probe(addr, f"{echo.url}/bytes?n=4096", timeout=10, max_body=8192)
        assert result.ok
        assert len(result.body) == 4096
