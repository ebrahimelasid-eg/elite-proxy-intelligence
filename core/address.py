"""Address parsing, normalisation and validation.

Accepted forms (spec section 4):
    IP:PORT
    PROTOCOL://IP:PORT
    PROTOCOL://USERNAME:PASSWORD@HOST:PORT
plus the four-field ``HOST:PORT:USER:PASS`` form that appears in several lists,
JSON objects (``{"protocol","host","port"}`` or monosans-style with nested
geolocation) and CSV rows.

Rules enforced here:
  * protocol must be one of http, https, socks4, socks4a, socks5, socks5h
    (socks5h is normalised to socks5 - we always resolve remotely)
  * port must be 1..65535
  * host must be an IP address unless ``allow_hostname`` is set (provider
    gateways legitimately use hostnames; public lists do not)
  * anything inside the blocklist is rejected with BLOCKED_RANGE
Credentials are parsed but never logged: ``redacted()`` masks them.
"""
from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from typing import Iterable, Optional

SUPPORTED_PROTOCOLS = ("http", "https", "socks4", "socks4a", "socks5")
PROTOCOL_ALIASES = {
    "socks5h": "socks5",
    "socks5://": "socks5",
    "sock5": "socks5",
    "socks": "socks5",
    "socks4a": "socks4a",
    "http": "http",
    "https": "https",
    "ssl": "https",
}


class ParseError(Exception):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class ProxyAddress:
    protocol: str
    host: str
    port: int
    username: Optional[str] = None
    password: Optional[str] = None

    @property
    def key(self) -> str:
        """Identity used for deduplication: host:port.

        The protocol is deliberately NOT part of the identity: the same endpoint
        appears in an http list and a socks5 list, and the real protocol is
        established by the protocol-validation test, not by a list's filename.
        """
        return f"{self.host.lower()}:{self.port}"

    @property
    def display(self) -> str:
        return f"{self.protocol}://{self.host}:{self.port}"

    @property
    def has_auth(self) -> bool:
        return bool(self.username)

    def redacted(self) -> str:
        if self.has_auth:
            return f"{self.protocol}://***:***@{self.host}:{self.port}"
        return self.key


def normalise_protocol(raw: str) -> str:
    p = (raw or "").strip().lower()
    if p.endswith("://"):
        p = p[:-3]
    p = PROTOCOL_ALIASES.get(p, p)
    if p not in SUPPORTED_PROTOCOLS:
        raise ParseError("BAD_SCHEME", raw)
    return p


def _valid_port(raw: str) -> int:
    try:
        port = int(str(raw).strip())
    except (TypeError, ValueError):
        raise ParseError("INVALID_PORT", str(raw))
    if not 1 <= port <= 65535:
        raise ParseError("INVALID_PORT", str(raw))
    return port


def _split_authority(authority: str):
    user = pwd = None
    hostport = authority
    if "@" in authority:
        creds, hostport = authority.rsplit("@", 1)
        if ":" in creds:
            user, pwd = creds.split(":", 1)
        else:
            user = creds
    if hostport.startswith("["):  # IPv6 literal
        host, _, rest = hostport[1:].partition("]")
        port = rest.lstrip(":")
        return host, port, user, pwd
    if hostport.count(":") != 1:
        raise ParseError("MISSING_PORT", authority)
    host, port = hostport.rsplit(":", 1)
    return host, port, user, pwd


class Blocklist:
    def __init__(self, cidrs: Iterable[str] = (), addresses: Iterable[str] = ()):
        self.networks = []
        for c in cidrs:
            try:
                self.networks.append(ipaddress.ip_network(str(c).strip(), strict=False))
            except ValueError:
                continue
        self.addresses = {str(a).strip() for a in addresses}

    def blocked(self, host: str) -> bool:
        if host in self.addresses:
            return True
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return False
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved:
            return True
        return any(ip in net for net in self.networks if net.version == ip.version)

    @classmethod
    def from_yaml(cls, path) -> "Blocklist":
        import yaml

        raw = yaml.safe_load(open(path, encoding="utf-8")) or {}
        return cls(raw.get("cidrs", []), raw.get("addresses", []))


def parse_address(
    text: str,
    default_protocol: Optional[str] = None,
    allow_hostname: bool = False,
    blocklist: Optional[Blocklist] = None,
) -> ProxyAddress:
    """Parse one candidate line into a validated ProxyAddress."""
    if text is None:
        raise ParseError("EMPTY", "")
    line = str(text).strip().strip('"').strip("'")
    if not line or line.startswith("#") or line.startswith("//"):
        raise ParseError("EMPTY", "")

    protocol: Optional[str] = None
    if "://" in line:
        scheme, _, rest = line.partition("://")
        protocol = normalise_protocol(scheme)
        line = rest
    elif default_protocol:
        dp = str(default_protocol).strip().lower()
        protocol = "unknown" if dp == "unknown" else normalise_protocol(dp)

    # HOST:PORT:USER:PASS  (four colon-separated fields, no scheme)
    if "@" not in line and protocol is None and line.count(":") == 3:
        host, port, user, pwd = line.split(":", 3)
        protocol = "unknown" if (default_protocol or "").lower() == "unknown" else (
            normalise_protocol(default_protocol) if default_protocol else "http")
    else:
        host, port, user, pwd = _split_authority(line)
        if protocol is None:
            dp = (default_protocol or "http").strip().lower()
            # a list may declare no protocol at all: keep it as "unknown" and let
            # the protocol-validation test establish the real one
            protocol = "unknown" if dp == "unknown" else normalise_protocol(dp)

    host = (host or "").strip()
    if not host:
        raise ParseError("INVALID_HOST", "")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not allow_hostname:
            raise ParseError("INVALID_IP", host)
        if not _valid_hostname(host):
            raise ParseError("INVALID_HOST", host)

    port_i = _valid_port(port)
    if blocklist is not None and blocklist.blocked(host):
        raise ParseError("BLOCKED_RANGE", host)
    return ProxyAddress(protocol=protocol, host=host, port=port_i,
                        username=user or None, password=pwd or None)


def _valid_hostname(host: str) -> bool:
    if len(host) > 253 or host.startswith("-") or host.endswith("-"):
        return False
    return all(part and len(part) <= 63 for part in host.split("."))


def parse_json_item(item, default_protocol: Optional[str] = None,
                    allow_hostname: bool = True,
                    blocklist: Optional[Blocklist] = None) -> ProxyAddress:
    if isinstance(item, str):
        return parse_address(item, default_protocol, allow_hostname, blocklist)
    if not isinstance(item, dict):
        raise ParseError("INVALID_JSON", type(item).__name__)
    proto = item.get("protocol") or item.get("type") or item.get("proxy_type") or default_protocol or "http"
    host = item.get("host") or item.get("ip") or item.get("server") or item.get("address")
    port = item.get("port")
    if host is None or port is None:
        raise ParseError("MISSING_FIELDS", json.dumps(sorted(item.keys()))[:200])
    return parse_address(
        f"{proto}://{host}:{port}"
        + (f"@{item['username']}:{item.get('password','')}" if False else ""),
        default_protocol=default_protocol,
        allow_hostname=allow_hostname,
        blocklist=blocklist,
    ) if not item.get("username") else ProxyAddress(
        protocol=normalise_protocol(str(proto)),
        host=str(host).strip(),
        port=_valid_port(port),
        username=str(item.get("username")),
        password=str(item.get("password") or ""),
    )
