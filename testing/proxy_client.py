"""Raw proxy client for HTTP, HTTPS, SOCKS4/4a and SOCKS5 proxies.

Why hand-rolled instead of a library: the validation engine needs the connect
time and the time-to-first-byte separated per hop, for every protocol, with the
same code path.  aiohttp covers HTTP proxies only, so a small explicit client
keeps the measurements comparable and the error codes honest.

Nothing here decides *what* may be tested; the validation engine does that.
"""
from __future__ import annotations

import asyncio
import base64
import ipaddress
import ssl
import time
from dataclasses import dataclass, field
from typing import Dict, Optional, Tuple
from urllib.parse import urlsplit

USER_AGENT = "EliteProxyIntelligence/1.0"

ERROR_CODES = (
    "TIMEOUT", "DNS_ERROR", "CONNECT_REFUSED", "CONNECT_RESET", "PROXY_AUTH_REQUIRED",
    "PROXY_CONNECT_FAILED", "SOCKS_ERROR", "TLS_ERROR", "BAD_RESPONSE", "EMPTY_RESPONSE",
    "UNSUPPORTED_PROTOCOL",
)


@dataclass
class ProbeResult:
    ok: bool
    status: Optional[int] = None
    body: bytes = b""
    headers: Dict[str, str] = field(default_factory=dict)
    connect_ms: float = 0.0
    ttfb_ms: float = 0.0
    total_ms: float = 0.0
    error_code: Optional[str] = None
    error_detail: Optional[str] = None
    protocol_used: Optional[str] = None

    def json(self) -> dict:
        return {
            "ok": self.ok, "status": self.status, "connect_ms": round(self.connect_ms, 1),
            "ttfb_ms": round(self.ttfb_ms, 1), "total_ms": round(self.total_ms, 1),
            "error_code": self.error_code, "error_detail": self.error_detail,
            "protocol_used": self.protocol_used, "body_len": len(self.body),
        }


class ProxyConnectError(Exception):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}")
        self.code = code if code in ERROR_CODES else "BAD_RESPONSE"
        self.detail = detail


# --------------------------------------------------------------------- tunnels
async def _http_connect(proxy, host: str, port: int, timeout: float):
    use_tls = proxy.protocol == "https"
    ctx = None
    if use_tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # proxy TLS is often self-signed
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(proxy.host, proxy.port, ssl=ctx), timeout
    )
    lines = [f"CONNECT {host}:{port} HTTP/1.1", f"Host: {host}:{port}", f"User-Agent: {USER_AGENT}"]
    if proxy.username:
        token = base64.b64encode(f"{proxy.username}:{proxy.password or ''}".encode()).decode()
        lines.append(f"Proxy-Authorization: Basic {token}")
    writer.write(("\r\n".join(lines) + "\r\n\r\n").encode())
    await writer.drain()
    try:
        head, _ = await asyncio.wait_for(_read_head(reader), timeout)
    except asyncio.IncompleteReadError as exc:
        raise ProxyConnectError("CONNECT_RESET", f"closed during CONNECT ({len(exc.partial)} bytes)")
    status_line = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    parts = status_line.split(" ")
    code = parts[1] if len(parts) > 1 else "?"
    if code == "407":
        raise ProxyConnectError("PROXY_AUTH_REQUIRED", status_line[:120])
    if code != "200":
        raise ProxyConnectError("PROXY_CONNECT_FAILED", status_line[:120])
    return reader, writer


async def _socks4_connect(proxy, host: str, port: int, timeout: float):
    reader, writer = await asyncio.wait_for(asyncio.open_connection(proxy.host, proxy.port), timeout)
    use_4a = proxy.protocol == "socks4a"
    try:
        addr_bytes = ipaddress.IPv4Address(host).packed
    except ValueError:
        addr_bytes = b"\x00\x00\x00\x01"
        use_4a = True
    userid = (proxy.username or "").encode()
    req = b"\x04\x01" + port.to_bytes(2, "big") + addr_bytes + userid + b"\x00"
    if use_4a:
        req += host.encode() + b"\x00"
    writer.write(req)
    await writer.drain()
    reply = await asyncio.wait_for(reader.readexactly(8), timeout)
    if reply[0] != 0 or reply[1] != 90:
        raise ProxyConnectError("SOCKS_ERROR", f"socks4 reply code {reply[1]}")
    return reader, writer


async def _socks5_connect(proxy, host: str, port: int, timeout: float):
    reader, writer = await asyncio.wait_for(asyncio.open_connection(proxy.host, proxy.port), timeout)
    methods = b"\x00\x02" if proxy.username else b"\x00"
    writer.write(b"\x05" + bytes([len(methods)]) + methods)
    await writer.drain()
    ver_method = await asyncio.wait_for(reader.readexactly(2), timeout)
    if ver_method[0] != 5:
        raise ProxyConnectError("SOCKS_ERROR", f"bad version {ver_method[0]}")
    method = ver_method[1]
    if method == 0x02:
        user = (proxy.username or "").encode()
        pwd = (proxy.password or "").encode()
        writer.write(b"\x01" + bytes([len(user)]) + user + bytes([len(pwd)]) + pwd)
        await writer.drain()
        auth = await asyncio.wait_for(reader.readexactly(2), timeout)
        if auth[1] != 0:
            raise ProxyConnectError("PROXY_AUTH_REQUIRED", "socks5 auth rejected")
    elif method != 0x00:
        raise ProxyConnectError("PROXY_AUTH_REQUIRED", f"socks5 no acceptable method ({method})")
    try:
        atyp, addr = b"\x01", ipaddress.IPv4Address(host).packed
    except ValueError:
        atyp, addr = b"\x03", bytes([len(host)]) + host.encode()
    writer.write(b"\x05\x01\x00" + atyp + addr + port.to_bytes(2, "big"))
    await writer.drain()
    reply = await asyncio.wait_for(reader.readexactly(4), timeout)
    if reply[1] != 0:
        raise ProxyConnectError("SOCKS_ERROR", f"socks5 reply code {reply[1]}")
    atyp = reply[3]
    if atyp == 1:
        await asyncio.wait_for(reader.readexactly(4), timeout)
    elif atyp == 3:
        length = await asyncio.wait_for(reader.readexactly(1), timeout)
        await asyncio.wait_for(reader.readexactly(length[0]), timeout)
    elif atyp == 4:
        await asyncio.wait_for(reader.readexactly(16), timeout)
    await asyncio.wait_for(reader.readexactly(2), timeout)
    return reader, writer


async def _start_tls(reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                     host: str, timeout: float):
    ctx = ssl.create_default_context()
    transport = writer.transport
    protocol = transport.get_protocol()
    new_transport = await asyncio.wait_for(
        asyncio.get_running_loop().start_tls(transport, protocol, ctx, server_hostname=host),
        timeout,
    )
    writer._transport = new_transport  # keep the StreamWriter pointed at the TLS transport
    return reader, writer


# --------------------------------------------------------------------- helpers
async def _read_head(reader: asyncio.StreamReader, limit: int = 65536) -> Tuple[bytes, bytes]:
    """Read up to the header terminator; return (head without terminator, leftover body)."""
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = await reader.read(1024)
        if not chunk:
            raise asyncio.IncompleteReadError(bytes(buf), None)
        buf.extend(chunk)
        if len(buf) > limit:
            raise ProxyConnectError("BAD_RESPONSE", "header too large")
    head, _, leftover = bytes(buf).partition(b"\r\n\r\n")
    return head, leftover


def _parse_head(head: bytes) -> Tuple[int, Dict[str, str]]:
    lines = head.split(b"\r\n")
    status_line = lines[0].decode("latin-1", "replace")
    parts = status_line.split(" ", 2)
    if len(parts) < 2 or not parts[0].startswith("HTTP/"):
        raise ProxyConnectError("BAD_RESPONSE", f"status line {status_line[:80]!r}")
    try:
        status = int(parts[1])
    except ValueError:
        raise ProxyConnectError("BAD_RESPONSE", f"status line {status_line[:80]!r}")
    headers: Dict[str, str] = {}
    for raw in lines[1:]:
        if not raw:
            continue
        name, _, value = raw.partition(b":")
        headers[name.decode("latin-1").strip().lower()] = value.decode("latin-1").strip()
    return status, headers


async def _read_body(reader: asyncio.StreamReader, headers: Dict[str, str],
                     max_body: int, timeout: float, initial: bytes = b"") -> bytes:
    if headers.get("transfer-encoding", "").lower() == "chunked":
        out = bytearray()
        while True:
            line = await asyncio.wait_for(reader.readuntil(b"\r\n"), timeout)
            try:
                size = int(line.strip().split(b";")[0], 16)
            except ValueError:
                break
            if size == 0:
                break
            out.extend(await asyncio.wait_for(reader.readexactly(size), timeout))
            await asyncio.wait_for(reader.readexactly(2), timeout)
            if len(out) >= max_body:
                break
        return bytes(out[:max_body])
    if headers.get("content-length", "").isdigit():
        n = min(int(headers["content-length"]), max_body)
        body = bytearray(initial[:n])
        if len(body) < n:
            body.extend(await asyncio.wait_for(reader.readexactly(n - len(body)), timeout))
        return bytes(body)
    chunks = bytearray(initial)
    while len(chunks) < max_body:
        chunk = await asyncio.wait_for(reader.read(65536), timeout)
        if not chunk:
            break
        chunks.extend(chunk)
    return bytes(chunks[:max_body])


# ------------------------------------------------------------------------ main
async def probe(proxy, url: str, timeout: float = 12.0, connect_timeout: float = 8.0,
                extra_headers: Optional[Dict[str, str]] = None,
                max_body: int = 1024 * 1024) -> ProbeResult:
    """Fetch ``url`` through ``proxy`` and time every stage."""
    parts = urlsplit(url)
    target_host = parts.hostname or ""
    target_port = parts.port or (443 if parts.scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    result = ProbeResult(ok=False, protocol_used=proxy.protocol)
    started = time.perf_counter()
    writer = None
    try:
        proto = proxy.protocol
        if proto in ("http", "https"):
            reader, writer = await _http_connect(proxy, target_host, target_port, connect_timeout)
        elif proto in ("socks4", "socks4a"):
            reader, writer = await _socks4_connect(proxy, target_host, target_port, connect_timeout)
        elif proto == "socks5":
            reader, writer = await _socks5_connect(proxy, target_host, target_port, connect_timeout)
        else:
            raise ProxyConnectError("UNSUPPORTED_PROTOCOL", proto)
        if parts.scheme == "https":
            reader, writer = await _start_tls(reader, writer, target_host, connect_timeout)
        result.connect_ms = (time.perf_counter() - started) * 1000.0

        headers = {
            "Host": target_host if target_port in (80, 443) else f"{target_host}:{target_port}",
            "User-Agent": USER_AGENT,
            "Accept": "*/*",
            "Connection": "close",
        }
        if extra_headers:
            headers.update(extra_headers)
        request = f"GET {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers.items()) + "\r\n"
        t_req = time.perf_counter()
        writer.write(request.encode())
        await writer.drain()
        first = await asyncio.wait_for(reader.read(1), timeout)
        result.ttfb_ms = (time.perf_counter() - t_req) * 1000.0
        if not first:
            raise ProxyConnectError("EMPTY_RESPONSE", "connection closed before any byte")
        head_rest, leftover = await asyncio.wait_for(_read_head(reader), timeout)
        status, hdrs = _parse_head(first + head_rest)
        result.status = status
        result.headers = hdrs
        result.body = await _read_body(reader, hdrs, max_body, timeout, leftover)
        result.ok = 200 <= status < 400
        if not result.ok:
            result.error_code = "BAD_RESPONSE"
            result.error_detail = f"HTTP {status}"
        result.total_ms = (time.perf_counter() - started) * 1000.0
    except asyncio.TimeoutError:
        result.error_code = "TIMEOUT"
        result.total_ms = (time.perf_counter() - started) * 1000.0
    except asyncio.IncompleteReadError as exc:
        result.error_code = "CONNECT_RESET"
        result.error_detail = f"incomplete read ({len(exc.partial)} bytes)"
        result.total_ms = (time.perf_counter() - started) * 1000.0
    except ProxyConnectError as exc:
        result.error_code = exc.code
        result.error_detail = exc.detail
        result.total_ms = (time.perf_counter() - started) * 1000.0
    except ConnectionRefusedError as exc:
        result.error_code = "CONNECT_REFUSED"
        result.error_detail = str(exc)[:200]
        result.total_ms = (time.perf_counter() - started) * 1000.0
    except ssl.SSLError as exc:
        result.error_code = "TLS_ERROR"
        result.error_detail = str(exc)[:200]
        result.total_ms = (time.perf_counter() - started) * 1000.0
    except OSError as exc:
        result.error_code = "CONNECT_RESET"
        result.error_detail = str(exc)[:200]
        result.total_ms = (time.perf_counter() - started) * 1000.0
    finally:
        if writer is not None:
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), 2)
            except Exception:  # noqa: BLE001 - closing must never mask the result
                pass
    return result
