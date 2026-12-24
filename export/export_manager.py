"""Export manager (spec section 10).

Formats: TXT, CSV, JSON.  Subsets: all candidates, working, anonymous, elite,
per source, per country, per protocol, per provider.

Credentials are NOT exported by default.  Exporting them is a separate,
explicitly requested operation that needs the decryption key, and it refuses to
run without one - the spec allows it only for proxies the operator has the
right to use, which is the operator's call to make, not a default.
"""
from __future__ import annotations

import csv
import datetime as dt
import io
import json
from pathlib import Path
from typing import Dict, List, Optional

from security.secrets_manager import SecretsManager

SUBSETS = ("all", "working", "anonymous", "elite", "by_source", "by_country", "by_protocol",
           "by_provider")


class ExportManager:
    def __init__(self, repository, secrets: Optional[SecretsManager] = None):
        self.repo = repository
        self.secrets = secrets or SecretsManager()

    # ------------------------------------------------------------------ rows
    def rows(self, subset: str = "elite", filters: Optional[dict] = None,
             limit: int = 1000000) -> List[dict]:
        filters = dict(filters or {})
        if subset == "all":
            return self.repo.candidate_rows(limit=limit)
        if subset == "elite":
            filters["elite_only"] = True
            return self.repo.elite_rows(limit=limit, filters=filters)
        if subset == "working":
            filters["elite_only"] = False
            return self.repo.elite_rows(limit=limit, filters=filters)
        if subset == "anonymous":
            filters["elite_only"] = False
            rows = self.repo.elite_rows(limit=limit, filters=filters)
            return [r for r in rows if r["anonymity"] in ("verified_elite", "verified_anonymous")]
        if subset == "by_source":
            return self.repo.rows_by_source(filters.get("source_key", ""), limit=limit)
        if subset == "by_country":
            return self.repo.elite_rows(limit=limit, filters={**filters, "elite_only": False})
        if subset == "by_protocol":
            return self.repo.elite_rows(limit=limit, filters={**filters, "elite_only": False})
        if subset == "by_provider":
            return self.repo.elite_rows(limit=limit, filters={**filters, "elite_only": False})
        raise ValueError(f"unknown subset: {subset}")

    # ---------------------------------------------------------------- writers
    def export(self, subset: str = "elite", fmt: str = "json", out_path: Optional[Path] = None,
               filters: Optional[dict] = None, include_credentials: bool = False) -> dict:
        rows = self.rows(subset, filters)
        if include_credentials:
            if not self.secrets.available:
                raise PermissionError(
                    "credential export needs ELITE_SECRET_KEY; refusing to write plain credentials"
                )
            rows = [self._with_credentials(r) for r in rows]
        fmt = fmt.lower()
        if out_path is None:
            out_path = Path(f"export-{subset}-{dt.datetime.now().strftime('%Y%m%d-%H%M%S')}.{fmt}")
        out_path = Path(out_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        if fmt == "json":
            payload = {
                "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
                "subset": subset, "count": len(rows),
                "credentials_included": include_credentials,
                "rows": rows,
            }
            out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        elif fmt == "csv":
            buffer = io.StringIO()
            fields = list(rows[0].keys()) if rows else ["address"]
            writer = csv.DictWriter(buffer, fieldnames=fields)
            writer.writeheader()
            for row in rows:
                writer.writerow(row)
            out_path.write_text(buffer.getvalue(), encoding="utf-8")
        elif fmt == "txt":
            lines = [r["address"] for r in rows]
            out_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
        else:
            raise ValueError(f"unknown format: {fmt}")
        return {"path": str(out_path), "count": len(rows), "format": fmt, "subset": subset,
                "credentials_included": include_credentials}

    def _with_credentials(self, row: dict) -> dict:
        enriched = dict(row)
        creds = self.repo.credentials_for(row["address"])
        enriched["username"] = creds.get("username") if creds else None
        enriched["password"] = creds.get("password") if creds else None
        return enriched
