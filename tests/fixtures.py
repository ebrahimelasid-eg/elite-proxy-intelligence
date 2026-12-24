"""Real local servers used by the tests.

Nothing here talks to the internet: the echo endpoint, the HTTP proxy and the
SOCKS5 proxy are genuine asyncio servers on 127.0.0.1, so the proxy client and
the validation engine are exercised for real rather than mocked.
"""
from __future__ import annotations

import asyncio
import contextlib
from dataclasses import dataclass
from urllib.parse import urlsplit

from testing.echo_server import start_echo


@dataclass
class Endpoint:
    host: str
    port: int

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionResetError, BrokenPipeError):
        pass
    finally:
        with contextlib.suppress(Exception):
            writer.close()


@contextlib.asynccontextmanager
async def running_echo():
    echo, runner, url = await start_echo(port=0)
    try:
        host, port = url.replace("http://", "").split(":")
        yield Endpoint(host, int(port)), echo
    finally:
        await runner.cleanup()


@contextlib.asynccontextmanager
async def running_http_proxy(extra_header: str = ""):
    """A real HTTP proxy: CONNECT tunnels and absolute-URI GETs."""

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = await reader.readuntil(b"\r\n\r\n")
        except asyncio.IncompleteReadError:
            writer.close()
            return
        first = head.split(b"\r\n")[0].decode("latin-1")
        parts = first.split(" ")
        if len(parts) < 3:
            writer.close()
            return
        method, target, _version = parts[0], parts[1], parts[2]
        try:
            if method.upper() == "CONNECT":
                host, _, port = target.rpartition(":")
                up_r, up_w = await asyncio.open_connection(host, int(port))
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
                await asyncio.gather(_pipe(reader, up_w), _pipe(up_r, writer))
            else:
                url = urlsplit(target)
                up_r, up_w = await asyncio.open_connection(url.hostname, url.port or 80)
                path = url.path or "/"
                if url.query:
                    path += "?" + url.query
                headers = [ln for ln in head.split(b"\r\n")[1:] if ln
                           and not ln.lower().startswith(b"proxy-")]
                if extra_header:
                    headers.append(extra_header.encode())
                request = f"{method} {path} HTTP/1.1\r\n".encode() + b"\r\n".join(headers) + b"\r\n\r\n"
                up_w.write(request)
                await up_w.drain()
                await asyncio.gather(_pipe(up_r, writer))
        except Exception:  # noqa: BLE001
            with contextlib.suppress(Exception):
                writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        yield Endpoint("127.0.0.1", port)
    finally:
        server.close()
        await server.wait_closed()


@contextlib.asynccontextmanager
async def running_socks5_proxy():
    """A real SOCKS5 proxy (no auth), enough for the client's handshake."""

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            greeting = await reader.readexactly(2)
            methods = await reader.readexactly(greeting[1])
            if 0 not in methods:
                writer.close()
                return
            writer.write(b"\x05\x00")
            await writer.drain()
            header = await reader.readexactly(4)
            atyp = header[3]
            if atyp == 1:
                host = ".".join(str(b) for b in await reader.readexactly(4))
            elif atyp == 3:
                length = (await reader.readexactly(1))[0]
                host = (await reader.readexactly(length)).decode()
            else:
                host = ".".join(str(b) for b in await reader.readexactly(16))
            port = int.from_bytes(await reader.readexactly(2), "big")
            up_r, up_w = await asyncio.open_connection(host, port)
            writer.write(b"\x05\x00\x00\x01" + b"\x00\x00\x00\x00" + b"\x00\x00")
            await writer.drain()
            await asyncio.gather(_pipe(reader, up_w), _pipe(up_r, writer))
        except Exception:  # noqa: BLE001
            with contextlib.suppress(Exception):
                writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        yield Endpoint("127.0.0.1", port)
    finally:
        server.close()
        await server.wait_closed()
