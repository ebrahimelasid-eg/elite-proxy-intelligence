"""Import engine: TXT, CSV, JSON, manual paste, API and local files.

Memory stays bounded: lines are parsed and folded into a per-source unique set,
then flushed to SQLite in batches, so a 240,000-line list never has to be held
as ORM objects.
"""
from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, Iterator, List, Optional

from core.address import Blocklist, ParseError, ProxyAddress, parse_address, parse_json_item
from security.secrets_manager import SecretsManager, SecretsUnavailable


@dataclass
class SourceImportStats:
    source_key: str
    received: int = 0
    rejected: int = 0
    unique_in_source: int = 0
    new_in_db: int = 0
    existing_in_db: int = 0
    source_links: int = 0
    with_credentials: int = 0
    rejections: Dict[str, int] = field(default_factory=dict)

    @property
    def cross_source_duplicates(self) -> int:
        return self.existing_in_db

    def as_dict(self) -> dict:
        return {
            "source_key": self.source_key,
            "received": self.received,
            "rejected": self.rejected,
            "unique_in_source": self.unique_in_source,
            "new_in_db": self.new_in_db,
            "existing_in_db": self.existing_in_db,
            "cross_source_duplicates": self.cross_source_duplicates,
            "source_links": self.source_links,
            "with_credentials": self.with_credentials,
            "rejections": dict(sorted(self.rejections.items())),
        }


class ImportEngine:
    def __init__(self, repository, blocklist: Optional[Blocklist] = None,
                 secrets: Optional[SecretsManager] = None, batch_size: int = 5000,
                 allow_hostname: bool = False):
        self.repo = repository
        self.blocklist = blocklist or Blocklist()
        self.secrets = secrets or SecretsManager()
        self.batch_size = batch_size
        self.allow_hostname = allow_hostname

    # ------------------------------------------------------------ text forms
    def import_lines(self, source_key: str, lines: Iterable[str],
                     default_protocol: str = "unknown") -> SourceImportStats:
        stats = SourceImportStats(source_key=source_key)
        seen: Dict[str, ProxyAddress] = {}
        buffer: List[tuple] = []

        def flush() -> None:
            nonlocal buffer
            if not buffer:
                return
            outcome = self.repo.import_candidates(buffer, {source_key: self._source_id(source_key)})
            stats.new_in_db += outcome["inserted"]
            stats.existing_in_db += outcome["updated"]
            stats.source_links += outcome["source_links"]
            buffer = []

        for raw in lines:
            stats.received += 1
            line = (raw or "").strip()
            if not line or line.startswith("#"):
                stats.received -= 1
                continue
            try:
                addr = parse_address(line, default_protocol=default_protocol,
                                     allow_hostname=self.allow_hostname, blocklist=self.blocklist)
            except ParseError as exc:
                stats.rejected += 1
                stats.rejections[exc.code] = stats.rejections.get(exc.code, 0) + 1
                continue
            if addr.key in seen:
                continue
            seen[addr.key] = addr
            user_enc = pwd_enc = None
            if addr.has_auth:
                stats.with_credentials += 1
                try:
                    user_enc = self.secrets.encrypt(addr.username)
                    pwd_enc = self.secrets.encrypt(addr.password)
                except SecretsUnavailable:
                    user_enc = pwd_enc = None
            buffer.append((addr.key, addr.protocol, addr.host, addr.port, user_enc, pwd_enc,
                           [source_key], line))
            if len(buffer) >= self.batch_size:
                flush()
        flush()
        stats.unique_in_source = len(seen)
        return stats

    def import_text(self, source_key: str, text: str, default_protocol: str = "unknown") -> SourceImportStats:
        return self.import_lines(source_key, text.splitlines(), default_protocol)

    def import_file(self, source_key: str, path: Path,
                    default_protocol: str = "unknown") -> SourceImportStats:
        path = Path(path)
        suffix = path.suffix.lower()
        if suffix == ".json":
            return self.import_json(source_key, path.read_text(encoding="utf-8"), default_protocol)
        if suffix == ".csv":
            return self.import_csv(source_key, path.read_text(encoding="utf-8"), default_protocol)
        return self.import_lines(source_key, path.read_text(encoding="utf-8").splitlines(),
                                 default_protocol)

    # ------------------------------------------------------------- JSON/CSV
    def import_json(self, source_key: str, text: str, default_protocol: str = "unknown") -> SourceImportStats:
        data = json.loads(text)
        if isinstance(data, dict):
            for key in ("proxies", "data", "items", "results"):
                if isinstance(data.get(key), list):
                    data = data[key]
                    break
        lines: List[str] = []
        stats = SourceImportStats(source_key=source_key)
        for item in data if isinstance(data, list) else []:
            stats.received += 1
            try:
                addr = parse_json_item(item, default_protocol or "http",
                                       allow_hostname=True, blocklist=self.blocklist)
            except ParseError as exc:
                stats.rejected += 1
                stats.rejections[exc.code] = stats.rejections.get(exc.code, 0) + 1
                continue
            lines.append(addr.display if not addr.has_auth else
                         f"{addr.protocol}://{addr.username}:{addr.password}@{addr.host}:{addr.port}")
        merged = self.import_lines(source_key, lines, default_protocol)
        merged.received += stats.received - len(lines)
        merged.rejected += stats.rejected
        for code, n in stats.rejections.items():
            merged.rejections[code] = merged.rejections.get(code, 0) + n
        return merged

    def import_csv(self, source_key: str, text: str, default_protocol: str = "unknown") -> SourceImportStats:
        reader = csv.DictReader(io.StringIO(text))
        lines: List[str] = []
        skipped = 0
        for row in reader:
            host = row.get("ip") or row.get("host") or row.get("address") or row.get("server")
            port = row.get("port")
            proto = row.get("protocol") or row.get("type") or default_protocol
            if not host or not port:
                skipped += 1
                continue
            user = row.get("username") or row.get("user")
            pwd = row.get("password") or row.get("pass")
            if user:
                lines.append(f"{proto}://{user}:{pwd or ''}@{host}:{port}")
            else:
                lines.append(f"{proto}://{host}:{port}")
        stats = self.import_lines(source_key, lines, default_protocol)
        stats.received += skipped
        stats.rejected += skipped
        if skipped:
            stats.rejections["MISSING_FIELDS"] = stats.rejections.get("MISSING_FIELDS", 0) + skipped
        return stats

    # -------------------------------------------------------------- helpers
    def _source_id(self, source_key: str) -> int:
        ids = self.repo.source_ids()
        if source_key not in ids:
            return self.repo.upsert_source({"key": source_key, "name": source_key, "kind": "file"})
        return ids[source_key]
