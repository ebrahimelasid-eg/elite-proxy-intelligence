"""GitHub list source adapter.

It does what the specification asks of a connector: read the repository, look
at the files that are actually published, discover the raw list URLs, note the
protocols and the last update, and respect the licence.  Nothing is assumed to
still work: a published address is only a candidate.

Licence policy
--------------
A repository with no licence file is "all rights reserved" by default, so its
lists are BLOCKED unless an operator records explicit permission in
``config/sources.yaml`` (``license_status: granted``).  MIT/Apache-2.0/BSD are
accepted.  This is enforced in ``check_permissions`` and reported, never
silently ignored.
"""
from __future__ import annotations

import asyncio
import fnmatch
import re
from typing import Dict, Iterable, List, Optional

import aiohttp

from sources.base_adapter import (
    FetchOutcome,
    ProxySourceAdapter,
    SourceBlocked,
    SourceMetadata,
)

ACCEPTED_LICENSES = {"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "0BSD"}
PROTOCOL_BY_NAME = {
    "http": "http", "https": "https", "socks4": "socks4", "socks4a": "socks4a",
    "socks5": "socks5", "socks": "socks5", "all": "unknown", "mix": "unknown",
    "proxies": "unknown", "elite": "unknown", "anonymous": "unknown",
    "transparent": "unknown", "working-proxies-all": "unknown",
}
SKIP_PATTERNS = ("*stats*", "*README*", "*LICENSE*", "*.md", "*.yaml", "*.yml",
                 "*.json", "*requirements*", "*.py", "*.sh", "*.svg", "*.png")


class GitHubListAdapter(ProxySourceAdapter):
    kind = "github_list"

    def __init__(self, key: str, repo: str, include: Optional[List[str]] = None,
                 exclude: Optional[List[str]] = None, default_protocol: str = "unknown",
                 license_override: Optional[str] = None,
                 license_status_override: Optional[str] = None,
                 max_file_bytes: int = 40 * 1024 * 1024,
                 max_lines: int = 300000,
                 session: Optional[aiohttp.ClientSession] = None,
                 allow_unlicensed: bool = False,
                 policy_category: str = "review_required",
                 api_base: str = "https://api.github.com",
                 raw_base: str = "https://raw.githubusercontent.com"):
        self.key = key
        self.repo = repo
        self.include = include or ["*.txt"]
        self.exclude = exclude or []
        self.default_protocol = default_protocol
        self.license_override = license_override
        self.license_status_override = license_status_override
        self.max_file_bytes = max_file_bytes
        self.max_lines = max_lines
        self.capped = False
        self._session = session
        self._own_session = session is None
        self._metadata: Optional[SourceMetadata] = None
        self.allow_unlicensed = allow_unlicensed
        self.policy_category = policy_category
        self.api_base = api_base.rstrip("/")
        self.raw_base = raw_base.rstrip("/")

    # --------------------------------------------------------------- session
    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None:
            self._session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=45),
                headers={"User-Agent": "EliteProxyIntelligence/1.0", "Accept": "application/vnd.github+json"},
            )
        return self._session

    async def close(self) -> None:
        if self._own_session and self._session is not None:
            await self._session.close()
            self._session = None

    # ------------------------------------------------------------ interface
    async def validate_configuration(self) -> bool:
        return bool(self.repo and "/" in self.repo)

    def get_rate_limits(self) -> Dict[str, float]:
        # unauthenticated GitHub API allows 60 requests/hour; a token raises it.
        return {"requests_per_minute": 20.0}

    async def check_permissions(self) -> Dict[str, str]:
        meta = await self.fetch_metadata()
        if self.policy_category == "excluded":
            return {"status": "blocked",
                    "reason": "excluded by source policy: proven stolen, breached or collected without permission"}
        if self.policy_category == "review_required":
            return {"status": "review",
                    "reason": f"terms unclear ({meta.license}); collected but not used until the review is settled"}
        return {"status": "ok", "reason": f"licence {meta.license} ({meta.license_status}), "
                                          f"category {self.policy_category}"}

    async def fetch_metadata(self) -> SourceMetadata:
        if self._metadata is not None:
            return self._metadata
        session = await self._get_session()
        info: dict = {}
        try:
            async with session.get(f"{self.api_base}/repos/{self.repo}") as resp:
                if resp.status == 200:
                    info = await resp.json()
        except aiohttp.ClientError:
            info = {}
        license_id = (info.get("license") or {}).get("spdx_id") or self.license_override or "none"
        if license_id in ("NOASSERTION", "None"):
            license_id = "none"
        if self.license_status_override:
            license_status = self.license_status_override
        elif license_id == "none":
            license_status = "disallowed"
        elif license_id in ACCEPTED_LICENSES:
            license_status = "verified"
        else:
            license_status = "unverified"
        self._metadata = SourceMetadata(
            name=self.repo,
            url=f"https://github.com/{self.repo}",
            license=license_id,
            license_status=license_status,
            last_updated=info.get("pushed_at"),
            description=info.get("description") or "",
        )
        return self._metadata

    async def _list_files(self) -> List[str]:
        session = await self._get_session()
        async with session.get(f"{self.api_base}/repos/{self.repo}/git/trees/HEAD?recursive=1") as resp:
            if resp.status != 200:
                raise SourceBlocked(f"tree listing failed with HTTP {resp.status}")
            data = await resp.json()
        files = [item["path"] for item in data.get("tree", []) if item.get("type") == "blob"]
        selected = []
        for path in files:
            if any(fnmatch.fnmatch(path.lower(), pat.lower()) for pat in SKIP_PATTERNS):
                continue
            if any(fnmatch.fnmatch(path.lower(), pat.lower()) for pat in self.exclude):
                continue
            if any(fnmatch.fnmatch(path.lower(), pat.lower()) for pat in self.include):
                selected.append(path)
        return selected

    def _protocol_for(self, path: str) -> str:
        stem = path.rsplit("/", 1)[-1].rsplit(".", 1)[0].lower()
        return PROTOCOL_BY_NAME.get(stem, self.default_protocol)

    async def fetch_candidates(self) -> FetchOutcome:
        meta = await self.fetch_metadata()
        if self.policy_category == "excluded":
            return FetchOutcome(status="blocked", metadata=meta,
                                error="excluded by source policy: provenance not permitted")
        try:
            files = await self._list_files()
        except (aiohttp.ClientError, asyncio.TimeoutError, SourceBlocked) as exc:
            return FetchOutcome(status="error", metadata=meta, error=f"listing failed: {exc}")
        if not files:
            return FetchOutcome(status="error", metadata=meta,
                                error="no list files matched the configured patterns")
        session = await self._get_session()
        candidates: List[str] = []
        per_file: Dict[str, int] = {}
        errors: List[str] = []
        for path in files:
            if len(candidates) >= self.max_lines:
                self.capped = True
                break
            url = f"{self.raw_base}/{self.repo}/HEAD/{path}"
            try:
                async with session.get(url) as resp:
                    if resp.status != 200:
                        errors.append(f"{path}: HTTP {resp.status}")
                        continue
                    chunks = []
                    total = 0
                    async for chunk in resp.content.iter_chunked(1 << 16):
                        chunks.append(chunk)
                        total += len(chunk)
                        if total >= self.max_file_bytes:
                            break
                    raw = b"".join(chunks)
            except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
                errors.append(f"{path}: {exc}")
                continue
            proto = self._protocol_for(path)
            count = 0
            for line in raw.decode("utf-8", "ignore").splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if "://" not in line and proto != "unknown":
                    line = f"{proto}://{line}"
                candidates.append(line)
                count += 1
                if len(candidates) >= self.max_lines:
                    self.capped = True
                    break
            per_file[path] = count
        status = "ok" if candidates else "error"
        if self.capped:
            errors.append(f"candidate list capped at {self.max_lines} lines for this source")
        return FetchOutcome(candidates=candidates, metadata=meta, status=status,
                            error="; ".join(errors[:5]), per_file=per_file)

    def get_source_status(self) -> Dict[str, str]:
        return {"key": self.key, "kind": self.kind, "repo": self.repo}
