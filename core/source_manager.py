"""Source manager: builds adapters from configuration and runs them.

Adding a source never means editing the application: a GitHub list is a YAML
entry, a provider is a YAML entry, a local file or a manual paste is a call.
"""
from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Dict, List, Optional

import aiohttp
import yaml

from core.address import Blocklist
from sources.base_adapter import FetchOutcome, ProxySourceAdapter
from sources.github_sources.github_list import GitHubListAdapter
from sources.providers.provider_adapter import ProviderAdapter
from security.secrets_manager import provider_credentials


class SourceManager:
    def __init__(self, sources_file: Path, providers_file: Path,
                 blocklist: Optional[Blocklist] = None,
                 session: Optional[aiohttp.ClientSession] = None,
                 policy_file: Optional[Path] = None):
        self.sources_file = Path(sources_file)
        self.providers_file = Path(providers_file)
        self.blocklist = blocklist or Blocklist()
        self._session = session
        self.adapters: Dict[str, ProxySourceAdapter] = {}
        self.policy_file = Path(policy_file) if policy_file else None
        self.policy: Dict[str, dict] = {}
        if self.policy_file and self.policy_file.exists():
            raw = yaml.safe_load(self.policy_file.read_text(encoding="utf-8")) or {}
            self.policy = raw.get("sources", {}) or {}

    # ---------------------------------------------------------------- build
    def load(self) -> Dict[str, ProxySourceAdapter]:
        github_cfg = (yaml.safe_load(self.sources_file.read_text(encoding="utf-8")) or {})
        for entry in github_cfg.get("github_lists", []):
            adapter = GitHubListAdapter(
                key=entry["key"],
                repo=entry["repo"],
                include=entry.get("include"),
                exclude=entry.get("exclude"),
                default_protocol=entry.get("default_protocol", "unknown"),
                license_override=entry.get("license"),
                license_status_override=entry.get("license_status"),
                allow_unlicensed=bool(entry.get("license_status") == "granted"),
                policy_category=(self.policy.get(entry["key"], {}) or {}).get("category", "review_required"),
                session=self._session,
            )
            self.adapters[adapter.key] = adapter

        if self.providers_file.exists():
            provider_cfg = yaml.safe_load(self.providers_file.read_text(encoding="utf-8")) or {}
            for entry in provider_cfg.get("providers", []):
                adapter = ProviderAdapter(
                    key=entry["key"],
                    name=entry.get("name", entry["key"]),
                    docs_url=entry.get("docs_url", ""),
                    endpoint_template=entry.get("endpoint_template"),
                    auth_style=entry.get("auth_style", "basic"),
                    response_format=entry.get("response_format", "text"),
                    json_path=entry.get("json_path", ""),
                    credentials=provider_credentials(entry["key"]),
                    session=self._session,
                    notes=entry.get("notes", ""),
                )
                self.adapters[adapter.key] = adapter
        return self.adapters

    # ------------------------------------------------------------------ run
    async def fetch_all(self, only: Optional[List[str]] = None,
                        concurrency: int = 4) -> Dict[str, FetchOutcome]:
        if not self.adapters:
            self.load()
        keys = [k for k in self.adapters if (only is None or k in only)]
        sem = asyncio.Semaphore(max(1, concurrency))
        results: Dict[str, FetchOutcome] = {}

        async def _one(key: str) -> None:
            adapter = self.adapters[key]
            async with sem:
                try:
                    if not await adapter.validate_configuration():
                        reason = (await adapter.check_permissions()).get("reason", "not configured")
                        results[key] = FetchOutcome(status="not_configured", error=reason)
                        return
                    results[key] = await adapter.fetch_candidates()
                except Exception as exc:  # noqa: BLE001 - a broken source must not kill the run
                    results[key] = FetchOutcome(status="error", error=f"{type(exc).__name__}: {exc}")

        await asyncio.gather(*(_one(k) for k in keys))
        return results

    async def close(self) -> None:
        for adapter in self.adapters.values():
            closer = getattr(adapter, "close", None)
            if closer:
                await closer()

    # -------------------------------------------------------------- summary
    def describe(self) -> List[dict]:
        return [
            {"key": a.key, "kind": a.kind,
             "rate_limits": a.get_rate_limits(),
             "status": a.get_source_status()}
            for a in self.adapters.values()
        ]
