"""Address parsing, normalisation and blocklist rules."""
from __future__ import annotations

import pytest

from core.address import Blocklist, ParseError, parse_address


def test_plain_ip_port():
    addr = parse_address("192.0.2.10:8080".replace("192.0.2.", "203.0.113."))
    assert addr.host == "203.0.113.10"
    assert addr.port == 8080
    assert addr.protocol == "http"
    assert addr.key == "203.0.113.10:8080"


def test_scheme_form():
    addr = parse_address("socks5://8.8.8.8:1080")
    assert addr.protocol == "socks5"
    assert addr.display == "socks5://8.8.8.8:1080"


def test_credentials_are_kept_and_redacted():
    addr = parse_address("http://user:secret@8.8.4.4:3128")
    assert addr.username == "user"
    assert addr.password == "secret"
    assert "secret" not in addr.redacted()
    assert addr.redacted().endswith("8.8.4.4:3128")


def test_socks5h_is_normalised():
    assert parse_address("socks5h://8.8.8.8:1080").protocol == "socks5"


def test_four_field_form():
    addr = parse_address("8.8.8.8:8080:user:pass")
    assert addr.username == "user" and addr.password == "pass"


@pytest.mark.parametrize("line,code", [
    ("8.8.8.8", "MISSING_PORT"),
    ("8.8.8.8:0", "INVALID_PORT"),
    ("8.8.8.8:70000", "INVALID_PORT"),
    ("ftp://8.8.8.8:21", "BAD_SCHEME"),
    ("example.com:8080", "INVALID_IP"),
    ("", "EMPTY"),
])
def test_invalid_lines_are_rejected_with_a_reason(line, code):
    with pytest.raises(ParseError) as exc:
        parse_address(line)
    assert exc.value.code == code


def test_hostname_allowed_only_when_asked():
    addr = parse_address("gate.provider.com:8000", allow_hostname=True)
    assert addr.host == "gate.provider.com"


def test_blocklist_rejects_private_and_reserved():
    blocklist = Blocklist(cidrs=["10.0.0.0/8", "192.168.0.0/16"], addresses=["169.254.169.254"])
    for line in ("10.1.2.3:80", "192.168.1.1:8080", "127.0.0.1:3128", "169.254.169.254:80"):
        with pytest.raises(ParseError) as exc:
            parse_address(line, blocklist=blocklist)
        assert exc.value.code == "BLOCKED_RANGE"


def test_identity_ignores_protocol():
    a = parse_address("http://8.8.8.8:8080")
    b = parse_address("socks5://8.8.8.8:8080")
    assert a.key == b.key == "8.8.8.8:8080"
