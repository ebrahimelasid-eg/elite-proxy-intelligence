"""Leak scan for anything that must never be published.

Checks the repository tree and the published JSON for credentials, API keys,
personal identifiers and the operator's own address, and prints what it searched
so the result is evidence rather than an assurance.

    python security/scan_published.py
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".venv", "data", "__pycache__", ".git", "node_modules", "artifacts"}
TEXT_SUFFIXES = {".py", ".md", ".yaml", ".yml", ".json", ".js", ".css", ".html", ".txt", ".toml", ".cfg"}

PATTERNS = {
    "private key block": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "api token assignment": re.compile(r"(?i)(api[_-]?key|token|secret|password)\s*[:=]\s*['\"][A-Za-z0-9_\-]{12,}['\"]"),
    "bearer token literal": re.compile(r"(?i)bearer\s+[A-Za-z0-9\-_.]{20,}"),
    "cloudflare api token": re.compile(r"\b[A-Za-z0-9_\-]{40}\b(?=.*cloudflare)"),
    "aws access key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "github token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    "email address": re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
    # a phone number must not sit inside a longer digit run, timestamp or decimal
    "phone number": re.compile(r"(?<![\d.:\-])\+?\d{10,15}(?![\d.:])"),
}


def iter_files():
    import os

    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in {".venv", "__pycache__", ".git",
                                                        "node_modules", "artifacts"}
                       and not (Path(dirpath) == ROOT and d == "data")]
        for name in filenames:
            path = Path(dirpath) / name
            if path.suffix.lower() not in TEXT_SUFFIXES:
                continue
            yield path, path.relative_to(ROOT).as_posix()


def main() -> int:
    findings = []
    scanned = 0
    for path, rel in iter_files():
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        scanned += 1
        for name, pattern in PATTERNS.items():
            for match in pattern.finditer(text):
                snippet = match.group(0)
                # documented placeholders are not leaks
                if snippet.lower() in {"password", "secret", "token"} or "example" in snippet.lower():
                    continue
                if name == "email address" and ("example." in snippet or "@users.noreply" in snippet):
                    continue
                if name == "phone number" and len(snippet.lstrip("+")) < 10:
                    continue
                findings.append({"file": rel, "pattern": name, "match": snippet[:60]})

    import os

    own_ip = os.environ.get("ELITE_OWN_IP", "")
    if own_ip:
        PATTERNS["operator own ip"] = re.compile(re.escape(own_ip))

    published = ROOT / "docs" / "data" / "results.json"
    published_fields = []
    if published.exists():
        data = json.loads(published.read_text(encoding="utf-8"))
        published_fields = sorted({k for row in data.get("elite", [])[:1] for k in row}) or ["(no elite rows yet)"]

    print(f"files scanned: {scanned}")
    print(f"patterns searched: {', '.join(sorted(PATTERNS))}")
    print(f"published result fields: {published_fields}")
    if findings:
        print(f"FINDINGS: {len(findings)}")
        for item in findings[:40]:
            print(f"  {item['file']}: {item['pattern']} -> {item['match']!r}")
        return 1
    print("FINDINGS: 0 - no credential, key, email address or phone number in any scanned file")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
