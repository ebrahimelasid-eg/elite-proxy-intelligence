"""Export manager: formats, subsets, credential guard."""
from __future__ import annotations

import csv
import json

import pytest

from database.repository import Repository
from export.export_manager import ExportManager
from security.secrets_manager import SecretsManager


def seed(tmp_path):
    repo = Repository(tmp_path / "e.sqlite")
    repo.create_all()
    sid = repo.upsert_source({"key": "s1", "name": "S1", "kind": "file",
                              "trust_category": "licensed_trusted", "trust_score": 90.0})
    rows = []
    for address, proto in (("8.8.8.8:8080", "http"), ("1.1.1.1:1080", "socks5")):
        host, port = address.split(":")
        rows.append((address, proto, host, int(port), None, None, ["s1"], address))
    repo.import_candidates(rows, {"s1": sid})
    repo.recompute_proxy_trust()
    for candidate in repo.next_candidates(10):
        repo.apply_outcome(candidate["id"], {"status": "alive", "anonymity": "verified_elite",
                                             "score": 88.0, "latency_ms_median": 120.0,
                                             "stability_pct": 100.0})
    return repo


def test_json_export(tmp_path):
    repo = seed(tmp_path)
    manager = ExportManager(repo, SecretsManager())
    out = tmp_path / "elite.json"
    outcome = manager.export("elite", "json", out)
    assert outcome["count"] == 2
    payload = json.loads(out.read_text())
    assert payload["credentials_included"] is False
    assert len(payload["rows"]) == 2
    repo.close()


def test_csv_and_txt_export(tmp_path):
    repo = seed(tmp_path)
    manager = ExportManager(repo, SecretsManager())
    csv_out = tmp_path / "elite.csv"
    manager.export("elite", "csv", csv_out)
    with csv_out.open() as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == 2 and "address" in rows[0]

    txt_out = tmp_path / "elite.txt"
    manager.export("elite", "txt", txt_out)
    lines = [ln for ln in txt_out.read_text().splitlines() if ln]
    assert sorted(lines) == ["1.1.1.1:1080", "8.8.8.8:8080"]
    repo.close()


def test_credential_export_is_refused_without_a_key(tmp_path):
    repo = seed(tmp_path)
    manager = ExportManager(repo, SecretsManager(""))
    with pytest.raises(PermissionError):
        manager.export("elite", "json", tmp_path / "creds.json", include_credentials=True)
    assert not (tmp_path / "creds.json").exists()
    repo.close()


def test_by_source_subset(tmp_path):
    repo = seed(tmp_path)
    manager = ExportManager(repo, SecretsManager())
    rows = manager.rows("by_source", {"source_key": "s1"})
    assert len(rows) == 2
    repo.close()
