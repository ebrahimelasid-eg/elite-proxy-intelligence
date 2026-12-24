"""Administrative audit trail (spec section 9, admin operations log)."""
from __future__ import annotations

import getpass
import os
from typing import Optional

from database.models import LogEntry


class AuditLog:
    """Thin wrapper that records admin actions with actor and reason."""

    def __init__(self, repository, actor: Optional[str] = None):
        self.repo = repository
        self.actor = actor or os.environ.get("ELITE_ACTOR") or _default_actor()

    def record(self, action: str, detail: Optional[dict] = None, level: str = "info") -> LogEntry:
        payload = {"action": action, "actor": self.actor}
        if detail:
            payload.update(detail)
        return self.repo.log("admin", f"{self.actor}: {action}", level=level, detail=payload)


def _default_actor() -> str:
    if os.environ.get("GITHUB_ACTIONS"):
        return f"github-actions:{os.environ.get('GITHUB_ACTOR', 'unknown')}"
    try:
        return f"local:{getpass.getuser()}"
    except Exception:  # pragma: no cover - exotic environments
        return "local:unknown"
