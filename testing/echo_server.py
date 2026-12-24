"""A tiny echo endpoint the engine owns.

This is the only kind of target the privacy, latency and throughput tests are
allowed to use (spec section 6): a server the operator controls that reports
what it actually saw - the client IP and the headers - and can serve a fixed
number of bytes for a throughput measurement.

In production the same contract is served by the Cloudflare Worker in
``worker/``; this module exists so the pipeline can be tested end to end
without touching the internet, and so a local run has an honest target.
"""
from __future__ import annotations

import asyncio
import json
import os
from typing import Dict, List, Optional

from aiohttp import web


class EchoApp:
    def __init__(self, max_bytes: int = 4 * 1024 * 1024):
        self.max_bytes = max_bytes
        self.requests: List[dict] = []

    def build(self) -> web.Application:
        app = web.Application()
        app.router.add_get("/ip", self.ip)
        app.router.add_get("/bytes", self.bytes)
        app.router.add_get("/health", self.health)
        return app

    async def ip(self, request: web.Request) -> web.Response:
        peer = request.transport.get_extra_info("peername") if request.transport else None
        payload = {
            "ip": peer[0] if peer else None,
            "port": peer[1] if peer else None,
            "headers": {k: v for k, v in request.headers.items()},
            "method": request.method,
            "path": request.path,
        }
        self.requests.append(payload)
        return web.json_response(payload)

    async def bytes(self, request: web.Request) -> web.Response:
        try:
            n = int(request.query.get("n", "262144"))
        except ValueError:
            n = 262144
        n = max(1, min(n, self.max_bytes))
        return web.Response(body=b"\x00" * n, content_type="application/octet-stream")

    async def health(self, request: web.Request) -> web.Response:
        return web.json_response({"ok": True})


async def start_echo(host: str = "127.0.0.1", port: int = 8099,
                     max_bytes: int = 4 * 1024 * 1024):
    echo = EchoApp(max_bytes=max_bytes)
    runner = web.AppRunner(echo.build(), access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, host, port)
    await site.start()
    actual_port = site._server.sockets[0].getsockname()[1]
    return echo, runner, f"http://{host}:{actual_port}"


def main() -> None:  # pragma: no cover - manual entry point
    port = int(os.environ.get("ECHO_PORT", "8099"))
    echo, runner, url = asyncio.get_event_loop().run_until_complete(start_echo(port=port))
    print(f"echo endpoint listening on {url}")
    asyncio.get_event_loop().run_forever()


if __name__ == "__main__":  # pragma: no cover
    main()
