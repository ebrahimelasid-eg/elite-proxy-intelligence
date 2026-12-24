"""Base interface every source adapter implements (spec section 2)."""
from __future__ import annotations

import abc
from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class SourceMetadata:
    name: str
    url: str = ""
    license: str = "unknown"
    license_status: str = "unverified"  # verified | unverified | disallowed
    last_updated: Optional[str] = None
    protocols: List[str] = field(default_factory=list)
    description: str = ""
    extra: Dict[str, str] = field(default_factory=dict)


@dataclass
class FetchOutcome:
    candidates: List[str] = field(default_factory=list)
    metadata: Optional[SourceMetadata] = None
    status: str = "ok"  # ok | error | blocked | not_configured
    error: str = ""
    per_file: Dict[str, int] = field(default_factory=dict)


class SourceError(RuntimeError):
    pass


class SourceBlocked(SourceError):
    """The source may not be used (license, permission or policy)."""


class ProxySourceAdapter(abc.ABC):
    key: str = "base"
    kind: str = "github_list"

    @abc.abstractmethod
    async def validate_configuration(self) -> bool:
        ...

    @abc.abstractmethod
    async def fetch_candidates(self) -> FetchOutcome:
        ...

    async def fetch_metadata(self) -> SourceMetadata:
        return SourceMetadata(name=self.key)

    async def check_permissions(self) -> Dict[str, str]:
        return {"status": "unknown", "reason": "not implemented"}

    def get_rate_limits(self) -> Dict[str, float]:
        return {"requests_per_minute": 30.0}

    def get_source_status(self) -> Dict[str, str]:
        return {"key": self.key, "kind": self.kind}
