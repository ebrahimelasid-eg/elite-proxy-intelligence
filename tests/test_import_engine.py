"""Import engine: formats, credentials, rejection accounting."""
from __future__ import annotations

import json

from core.address import Blocklist
from core.import_engine import ImportEngine
from database.repository import Repository
from security.secrets_manager import SecretsManager


def make(tmp_path, key_material="test-key"):
    repo = Repository(tmp_path / "i.sqlite")
    repo.create_all()
    repo.upsert_source({"key": "s1", "name": "S1", "kind": "file"})
    return repo, ImportEngine(repo, Blocklist(cidrs=["10.0.0.0/8"]),
                              SecretsManager(key_material), batch_size=100)


def test_txt_import_counts(tmp_path):
    repo, engine = make(tmp_path)
    stats = engine.import_text("s1", "8.8.8.8:8080\n8.8.4.4:3128\nbad-line\n10.1.1.1:80\n")
    assert stats.received == 4
    assert stats.unique_in_source == 2
    assert stats.rejected == 2
    assert stats.new_in_db == 2
    assert repo.counts()["candidates_total"] == 2
    repo.close()


def test_csv_import(tmp_path):
    repo, engine = make(tmp_path)
    text = "ip,port,protocol\n8.8.8.8,8080,http\n1.1.1.1,1080,socks5\n"
    stats = engine.import_csv("s1", text)
    assert stats.unique_in_source == 2
    protocols = repo.counts()["by_protocol"]
    assert protocols.get("socks5") == 1
    repo.close()


def test_json_import_accepts_objects(tmp_path):
    repo, engine = make(tmp_path)
    payload = json.dumps([{"protocol": "http", "host": "8.8.8.8", "port": 8080},
                          {"ip": "1.1.1.1", "port": 1080, "protocol": "socks5"}])
    stats = engine.import_json("s1", payload)
    assert stats.unique_in_source == 2
    repo.close()


def test_credentials_are_encrypted_not_stored_in_the_clear(tmp_path):
    repo, engine = make(tmp_path)
    engine.import_text("s1", "http://alice:s3cret@8.8.8.8:8080\n")
    from sqlalchemy import select
    from database.models import Proxy
    with repo.Session() as s:
        proxy = s.scalar(select(Proxy))
    assert proxy.has_auth is True
    assert proxy.username_enc and "alice" not in proxy.username_enc
    assert proxy.password_enc and "s3cret" not in proxy.password_enc
    assert engine.secrets.decrypt(proxy.password_enc) == "s3cret"
    repo.close()


def test_import_without_a_key_refuses_to_store_credentials(tmp_path):
    repo, engine = make(tmp_path, key_material="")
    stats = engine.import_text("s1", "http://alice:s3cret@8.8.8.8:8080\n")
    assert stats.with_credentials == 1
    from sqlalchemy import select
    from database.models import Proxy
    with repo.Session() as s:
        proxy = s.scalar(select(Proxy))
    assert proxy.username_enc is None
    repo.close()


def test_duplicate_across_two_sources_keeps_both(tmp_path):
    repo, engine = make(tmp_path)
    repo.upsert_source({"key": "s2", "name": "S2", "kind": "file"})
    engine.import_text("s1", "8.8.8.8:8080\n")
    stats = engine.import_text("s2", "8.8.8.8:8080\n")
    assert stats.new_in_db == 0
    assert stats.existing_in_db == 1
    assert stats.cross_source_duplicates == 1
    breakdown = {r["key"]: r for r in repo.source_breakdown()}
    assert breakdown["s1"]["unique_contributed"] == 1
    assert breakdown["s2"]["unique_contributed"] == 1
    repo.close()
