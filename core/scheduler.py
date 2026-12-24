"""Scheduler (spec section 11).

The scheduler never runs anything by itself in CI - GitHub Actions is the
clock.  What it does is decide, from the database, what is due now: which
sources to refresh, how many proxies are due for revalidation, and whether a
source's own refresh policy or rate limit forbids a fetch.  That keeps the
decision in one tested place and the workflow file dumb.
"""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from config.settings import Settings


@dataclass
class SchedulePlan:
    now: str
    sources_due: List[str] = field(default_factory=list)
    sources_skipped: Dict[str, str] = field(default_factory=dict)
    revalidation_due: int = 0
    actions: List[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "now": self.now, "sources_due": self.sources_due,
            "sources_skipped": self.sources_skipped,
            "revalidation_due": self.revalidation_due, "actions": self.actions,
        }


class Scheduler:
    def __init__(self, repository, settings: Settings,
                 source_interval_hours: Optional[Dict[str, float]] = None):
        self.repo = repository
        self.settings = settings
        # default refresh policy per source kind; a source may override it in
        # config/sources.yaml (refresh_hours).
        self.source_interval_hours = source_interval_hours or {}
        self.default_interval_hours = 6.0

    def plan(self, now: Optional[dt.datetime] = None) -> SchedulePlan:
        now = now or dt.datetime.now(dt.timezone.utc)
        plan = SchedulePlan(now=now.isoformat())
        for source in self.repo.list_sources():
            if not source["enabled"]:
                plan.sources_skipped[source["key"]] = "disabled"
                continue
            if source["license_status"] == "disallowed":
                plan.sources_skipped[source["key"]] = "licence not granted"
                continue
            last = source.get("last_fetch_at")
            interval = self.source_interval_hours.get(source["key"], self.default_interval_hours)
            if not last:
                plan.sources_due.append(source["key"])
                continue
            last_dt = dt.datetime.fromisoformat(last.replace("Z", "+00:00"))
            if (now - last_dt).total_seconds() / 3600.0 >= interval:
                plan.sources_due.append(source["key"])
            else:
                plan.sources_skipped[source["key"]] = (
                    f"refreshed {(now - last_dt).total_seconds() / 3600.0:.1f}h ago"
                )
        plan.revalidation_due = self.repo.due_for_revalidation()
        if plan.sources_due:
            plan.actions.append("fetch:" + ",".join(plan.sources_due))
        if plan.revalidation_due:
            plan.actions.append(f"validate:{plan.revalidation_due}")
        return plan
