"""Commercial provider adapter (spec section 2, second part).

One adapter class drives every provider, because each provider's *interface* is
documented in its own docs and configured in ``config/providers.yaml``:

    endpoint_template: "https://<host>/path?format=txt"   # null until verified
    auth_style: basic | bearer | query
    response_format: text | json
    json_path: data.proxies                              # for json responses

An adapter with no ``endpoint_template`` reports ``not_configured`` with the
reason "endpoint template not verified from provider docs" instead of guessing
an API path.  An adapter with no credentials reports ``not_configured`` with
"credentials missing".  Neither ever returns invented candidates.
"""
from __future__ import annotations

import asyncio
from typing import Dict, List, Optional

import aiohttp

from sources.base_adapter import FetchOutcome, ProxySourceAdapter, SourceMetadata


class ProviderAdapter(ProxySourceAdapter):
    kind = "provider"

    def __init__(self, key: str, name: str, docs_url: str,
                 endpoint_template: Optional[str] = None,
                 auth_style: str = "basic",
                 response_format: str = "text",
                 json_path: str = "",
                 credentials: Optional[dict] = None,
                 session: Optional[aiohttp.ClientSession] = None,
                 network_type: str = "unknown",
                 endpoint_kind: str = "proxy",
                 notes: str = ""):
        self.key = key
        self.name = name
        self.docs_url = docs_url
        self.endpoint_template = endpoint_template
        self.auth_style = auth_style
        self.response_format = response_format
        self.json_path = json_path
        self.credentials = credentials or {}
        self.network_type = network_type
        self.endpoint_kind = endpoint_kind
        self.notes = notes
        self._session = session
        self._own_session = session is None

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None:
            self._session = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=60))
        return self._session

    async def close(self) -> None:
        if self._own_session and self._session is not None:
            await self._session.close()
            self._session = None

    # ------------------------------------------------------------ interface
    async def validate_configuration(self) -> bool:
        return bool(self.endpoint_template) and bool(self.credentials.get("username")
                                                     or self.credentials.get("token"))

    async def fetch_metadata(self) -> SourceMetadata:
        return SourceMetadata(name=self.name, url=self.docs_url, license="provider terms",
                              license_status="provider_terms", description=self.notes)

    async def check_permissions(self) -> Dict[str, str]:
        if not self.credentials.get("username") and not self.credentials.get("token"):
            return {"status": "not_configured", "reason": "credentials missing (set provider secrets)"}
        if not self.endpoint_template:
            return {"status": "unverified",
                    "reason": "endpoint template not verified from provider docs"}
        return {"status": "ok", "reason": "credentials present and endpoint configured"}

    def get_rate_limits(self) -> Dict[str, float]:
        return {"requests_per_minute": 6.0}

    async def fetch_candidates(self) -> FetchOutcome:
        state = await self.check_permissions()
        if state["status"] != "ok":
            return FetchOutcome(status="not_configured", error=state["reason"],
                                metadata=await self.fetch_metadata())
        session = await self._get_session()
        url = self.endpoint_template
        headers = {}
        auth = None
        params = {}
        if self.auth_style == "basic":
            auth = aiohttp.BasicAuth(self.credentials.get("username", ""),
                                     self.credentials.get("password", ""))
        elif self.auth_style == "bearer":
            headers["Authorization"] = f"Bearer {self.credentials.get('token', '')}"
        elif self.auth_style == "query":
            params["token"] = self.credentials.get("token", "")
        try:
            async with session.get(url, headers=headers, auth=auth, params=params) as resp:
                body = await resp.text()
                if resp.status != 200:
                    return FetchOutcome(status="error", error=f"HTTP {resp.status}: {body[:200]}",
                                        metadata=await self.fetch_metadata())
        except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
            return FetchOutcome(status="error", error=f"{type(exc).__name__}: {exc}",
                                metadata=await self.fetch_metadata())
        lines: List[str] = []
        if self.response_format == "json":
            import json

            try:
                data = json.loads(body)
            except ValueError as exc:
                return FetchOutcome(status="error", error=f"invalid JSON: {exc}",
                                    metadata=await self.fetch_metadata())
            node = data
            for part in filter(None, self.json_path.split(".")):
                node = node.get(part, []) if isinstance(node, dict) else []
            if isinstance(node, list):
                lines = [str(x) if not isinstance(x, dict) else
                         f"{x.get('protocol', 'http')}://{x.get('host') or x.get('ip')}:{x.get('port')}"
                         for x in node]
        else:
            lines = [ln.strip() for ln in body.splitlines() if ln.strip()]
        return FetchOutcome(candidates=lines, metadata=await self.fetch_metadata(),
                            status="ok" if lines else "error",
                            error="" if lines else "provider returned an empty list")
