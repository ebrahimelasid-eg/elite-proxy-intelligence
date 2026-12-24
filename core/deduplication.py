"""Deduplication engine.

Rules (spec section 5):
  * duplicates are removed across all sources, not only inside one source
  * addresses are normalised before comparison (``core.address``)
  * invalid addresses are excluded with a reason, never silently dropped
  * every source of appearance is kept, with first/last seen and a hit count
  * the original source record is never deleted when duplicates merge
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Tuple

from core.address import Blocklist, ParseError, ProxyAddress, parse_address


@dataclass
class Rejected:
    line: str
    code: str
    detail: str
    source_key: str


@dataclass
class UniqueCandidate:
    address: ProxyAddress
    sources: List[str] = field(default_factory=list)
    raw_line: str = ""


@dataclass
class DedupStats:
    received: int = 0
    accepted: int = 0
    rejected: int = 0
    duplicates_within_batch: int = 0
    unique: int = 0
    cross_source_merges: int = 0
    rejections_by_code: Dict[str, int] = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {
            "received": self.received,
            "accepted": self.accepted,
            "rejected": self.rejected,
            "duplicates_within_batch": self.duplicates_within_batch,
            "unique": self.unique,
            "cross_source_merges": self.cross_source_merges,
            "rejections_by_code": dict(sorted(self.rejections_by_code.items())),
        }


class DeduplicationEngine:
    """Streams candidates in, yields unique candidates and rejection reasons."""

    def __init__(self, blocklist: Blocklist | None = None, default_protocol: str = "http",
                 allow_hostname: bool = False):
        self.blocklist = blocklist or Blocklist()
        self.default_protocol = default_protocol
        self.allow_hostname = allow_hostname
        self._seen: Dict[str, UniqueCandidate] = {}
        self.stats = DedupStats()

    def add(self, line: str, source_key: str) -> Tuple[UniqueCandidate | None, Rejected | None]:
        self.stats.received += 1
        try:
            addr = parse_address(line, self.default_protocol, self.allow_hostname, self.blocklist)
        except ParseError as exc:
            self.stats.rejected += 1
            self.stats.rejections_by_code[exc.code] = self.stats.rejections_by_code.get(exc.code, 0) + 1
            return None, Rejected(line=str(line)[:400], code=exc.code, detail=exc.detail, source_key=source_key)

        self.stats.accepted += 1
        existing = self._seen.get(addr.key)
        if existing is None:
            cand = UniqueCandidate(address=addr, sources=[source_key], raw_line=str(line)[:400])
            self._seen[addr.key] = cand
            self.stats.unique = len(self._seen)
            return cand, None

        self.stats.duplicates_within_batch += 1
        if source_key not in existing.sources:
            existing.sources.append(source_key)
            self.stats.cross_source_merges += 1
        return None, None

    def add_many(self, lines: Iterable[str], source_key: str):
        for line in lines:
            yield self.add(line, source_key)

    @property
    def unique_candidates(self) -> List[UniqueCandidate]:
        return list(self._seen.values())

    def __len__(self) -> int:
        return len(self._seen)


def dedupe_lines(lines: Iterable[str], source_key: str = "manual",
                 blocklist: Blocklist | None = None) -> Tuple[List[UniqueCandidate], DedupStats]:
    engine = DeduplicationEngine(blocklist=blocklist)
    for line in lines:
        engine.add(line, source_key)
    return engine.unique_candidates, engine.stats
