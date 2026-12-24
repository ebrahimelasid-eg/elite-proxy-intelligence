"""Source trust scoring, separate from technical quality.

Two scores are deliberately kept apart (operator instruction):
  * technical quality  - can the proxy carry traffic, how fast, how stable
  * source trust       - may this data be used, how reliable is the publisher

A proxy is never made Elite by a trusted source, and a technically perfect proxy
from an unresolved source is not Elite either.  This module only computes the
second score and the category; the gate lives in ``core.scoring_engine``.
"""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Optional

import yaml

CATEGORIES = ("licensed_trusted", "public_open", "review_required", "excluded")
SETTLED = ("licensed_trusted", "public_open")

# score components (sum 100)
W_TERMS = 40          # how clearly the owner states the data may be used
W_PERMISSION = 25     # written permission or a licence that covers this use
W_RECENCY = 20        # how recently the publisher updated the list
W_RELIABILITY = 15    # the source actually returns usable data when fetched

TERMS_POINTS = {"explicit_permission": 1.0, "restricted": 0.4, "none": 0.0}


@dataclass
class TrustFinding:
    category: str
    score: float
    terms: str
    permission_verified: bool
    evidence: Dict[str, str] = field(default_factory=dict)
    note: str = ""

    @property
    def settled(self) -> bool:
        return self.category in SETTLED

    def as_dict(self) -> dict:
        return {
            "category": self.category,
            "score": round(self.score, 1),
            "terms": self.terms,
            "permission_verified": self.permission_verified,
            "settled": self.settled,
            "note": self.note,
            "evidence": self.evidence,
        }


class SourceTrustEngine:
    def __init__(self, policy_file: Path | str | None = None):
        self.policy_file = Path(policy_file) if policy_file else None
        self.policy: Dict[str, dict] = {}
        if self.policy_file and self.policy_file.exists():
            raw = yaml.safe_load(self.policy_file.read_text(encoding="utf-8")) or {}
            self.policy = raw.get("sources", {}) or {}

    def policy_for(self, source_key: str) -> dict:
        entry = self.policy.get(source_key)
        if entry:
            return entry
        return self.policy.get("providers", {}) if source_key in self.policy.get("providers", {}) else {}

    def evaluate(self, source_key: str, last_updated: Optional[str] = None,
                 last_status: str = "never", candidates_seen: int = 0,
                 now: Optional[dt.datetime] = None) -> TrustFinding:
        entry = self.policy.get(source_key)
        if not isinstance(entry, dict):
            entry = {}
        terms = entry.get("terms", "none")
        category = entry.get("category", "review_required")
        if category not in CATEGORIES:
            category = "review_required"
        permission = bool(entry.get("permission_verified", False))

        score = W_TERMS * TERMS_POINTS.get(terms, 0.0)
        score += W_PERMISSION if permission else 0.0
        score += self._recency_points(last_updated, now)
        if last_status == "ok" and candidates_seen > 0:
            score += W_RELIABILITY
        if category == "excluded":
            score = 0.0
        return TrustFinding(
            category=category, score=score, terms=terms, permission_verified=permission,
            evidence=entry.get("evidence", {}) or {}, note=entry.get("note", ""),
        )

    @staticmethod
    def _recency_points(last_updated: Optional[str], now: Optional[dt.datetime]) -> float:
        if not last_updated:
            return 0.0
        now = now or dt.datetime.now(dt.timezone.utc)
        try:
            stamp = dt.datetime.fromisoformat(str(last_updated).replace("Z", "+00:00"))
        except ValueError:
            return 0.0
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=dt.timezone.utc)
        days = max(0.0, (now - stamp).total_seconds() / 86400.0)
        return W_RECENCY * max(0.0, 1.0 - days / 90.0)


def is_settled(category: str) -> bool:
    return category in SETTLED
