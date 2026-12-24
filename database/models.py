"""SQLAlchemy schema for ELITE PROXY INTELLIGENCE (SQLite by default).

TODO(spec section 7/8): the message carrying the explicit table list never
arrived.  The tables below cover every field the received sections demand
(sources of appearance, first/last seen, state history, raw test measurements,
five log types); names may be adjusted when the missing chunk lands.
"""
from __future__ import annotations

import datetime as dt

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship
from sqlalchemy.types import TypeDecorator


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


class UTCDateTime(TypeDecorator):
    """Stores UTC timestamps as fixed-width ISO-8601 text.

    Fixed width matters: due/expiry filters are string comparisons in SQL, so
    every stored and every compared value must use the same shape.
    """

    impl = String(32)
    cache_ok = True

    @staticmethod
    def format(value) -> str:
        if isinstance(value, str):
            return value
        if value.tzinfo is None:
            value = value.replace(tzinfo=dt.timezone.utc)
        return value.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"

    def process_bind_param(self, value, dialect):
        return None if value is None else self.format(value)

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        if isinstance(value, dt.datetime):
            return value if value.tzinfo else value.replace(tzinfo=dt.timezone.utc)
        text_value = str(value).strip()
        if text_value.endswith("Z"):
            text_value = text_value[:-1] + "+00:00"
        try:
            parsed = dt.datetime.fromisoformat(text_value)
        except ValueError:
            parsed = dt.datetime.strptime(str(value), "%Y-%m-%d %H:%M:%S.%f")
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=dt.timezone.utc)


class Base(DeclarativeBase):
    pass


class Source(Base):
    """A configured source: a GitHub list, a commercial provider, a file, manual."""

    __tablename__ = "sources"

    id: Mapped[int] = mapped_column(primary_key=True)
    key: Mapped[str] = mapped_column(String(80), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(200))
    kind: Mapped[str] = mapped_column(String(32))  # github_list | provider | file | manual
    url: Mapped[str] = mapped_column(String(500), default="")
    license: Mapped[str] = mapped_column(String(64), default="unknown")
    license_status: Mapped[str] = mapped_column(String(32), default="unverified")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    # runtime state
    last_fetch_at: Mapped[dt.datetime | None] = mapped_column(UTCDateTime, nullable=True)
    last_status: Mapped[str] = mapped_column(String(32), default="never")  # never|ok|error|blocked
    last_error: Mapped[str] = mapped_column(Text, default="")
    last_metadata: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    trust_category: Mapped[str] = mapped_column(String(24), default="review_required", index=True)
    trust_score: Mapped[float] = mapped_column(Float, default=0.0)
    trust_evidence: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    review_note: Mapped[str] = mapped_column(Text, default="")
    candidates_seen: Mapped[int] = mapped_column(Integer, default=0)
    unique_contributed: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[dt.datetime] = mapped_column(UTCDateTime, default=utcnow)


class Proxy(Base):
    """One unique proxy endpoint.  Identity is (protocol, host, port)."""

    __tablename__ = "proxies"

    id: Mapped[int] = mapped_column(primary_key=True)
    address: Mapped[str] = mapped_column(String(300), unique=True, index=True)
    protocol: Mapped[str] = mapped_column(String(16), index=True)
    host: Mapped[str] = mapped_column(String(253), index=True)
    port: Mapped[int] = mapped_column(Integer)
    hash_key: Mapped[int] = mapped_column(Integer, default=0, index=True)  # crc32(address) for sharding
    has_auth: Mapped[bool] = mapped_column(Boolean, default=False)
    username_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    password_enc: Mapped[str | None] = mapped_column(Text, nullable=True)

    network_type: Mapped[str] = mapped_column(String(24), default="unknown", index=True)
    provider_key: Mapped[str | None] = mapped_column(String(80), nullable=True, index=True)
    endpoint_kind: Mapped[str] = mapped_column(String(24), default="proxy")  # proxy | gateway

    status: Mapped[str] = mapped_column(String(24), default="new", index=True)
    first_seen_at: Mapped[dt.datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_seen_at: Mapped[dt.datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_tested_at: Mapped[dt.datetime | None] = mapped_column(UTCDateTime, nullable=True)
    next_eligible_at: Mapped[dt.datetime | None] = mapped_column(UTCDateTime, nullable=True)

    exit_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    country: Mapped[str | None] = mapped_column(String(8), nullable=True, index=True)
    asn: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    asn_org: Mapped[str | None] = mapped_column(String(200), nullable=True)
    anonymity: Mapped[str] = mapped_column(String(24), default="privacy_unknown", index=True)
    source_trust_score: Mapped[float] = mapped_column(Float, default=0.0, index=True)
    browser_usable: Mapped[bool] = mapped_column(Boolean, default=False,
                                                server_default=text("0"), index=True)
    browser_usable_reason: Mapped[str | None] = mapped_column(String(64), nullable=True)
    source_trust_status: Mapped[str] = mapped_column(String(16), default="pending", index=True)
    score: Mapped[float] = mapped_column(Float, default=0.0, index=True)

    latency_ms_mean: Mapped[float | None] = mapped_column(Float, nullable=True)
    latency_ms_median: Mapped[float | None] = mapped_column(Float, nullable=True, index=True)
    latency_ms_p95: Mapped[float | None] = mapped_column(Float, nullable=True)
    stability_pct: Mapped[float | None] = mapped_column(Float, nullable=True, index=True)
    throughput_kbps: Mapped[float | None] = mapped_column(Float, nullable=True)
    samples: Mapped[int] = mapped_column(Integer, default=0)
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0)
    last_error_code: Mapped[str | None] = mapped_column(String(48), nullable=True)

    sources: Mapped[list["ProxySource"]] = relationship(back_populates="proxy", cascade="all, delete-orphan")


class ProxySource(Base):
    """Every source a proxy appeared in.  Never deleted when duplicates merge."""

    __tablename__ = "proxy_sources"
    __table_args__ = (UniqueConstraint("proxy_id", "source_id", name="uq_proxy_source"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    proxy_id: Mapped[int] = mapped_column(ForeignKey("proxies.id", ondelete="CASCADE"), index=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("sources.id", ondelete="CASCADE"), index=True)
    first_seen_at: Mapped[dt.datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_seen_at: Mapped[dt.datetime] = mapped_column(UTCDateTime, default=utcnow)
    times_seen: Mapped[int] = mapped_column(Integer, default=1)
    raw_line: Mapped[str] = mapped_column(String(400), default="")

    proxy: Mapped[Proxy] = relationship(back_populates="sources")
    source: Mapped[Source] = relationship()


class TestRun(Base):
    __tablename__ = "test_runs"

    id: Mapped[int] = mapped_column(primary_key=True)
    started_at: Mapped[dt.datetime] = mapped_column(UTCDateTime, default=utcnow)
    finished_at: Mapped[dt.datetime | None] = mapped_column(UTCDateTime, nullable=True)
    mode: Mapped[str] = mapped_column(String(24), default="full")
    shard_index: Mapped[int] = mapped_column(Integer, default=0)
    shard_count: Mapped[int] = mapped_column(Integer, default=1)
    config_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    tested: Mapped[int] = mapped_column(Integer, default=0)
    passed: Mapped[int] = mapped_column(Integer, default=0)
    failed: Mapped[int] = mapped_column(Integer, default=0)
    skipped: Mapped[int] = mapped_column(Integer, default=0)
    notes: Mapped[str] = mapped_column(Text, default="")
    complete: Mapped[bool] = mapped_column(Boolean, default=False)


class TestResult(Base):
    __tablename__ = "test_results"

    id: Mapped[int] = mapped_column(primary_key=True)
    proxy_id: Mapped[int] = mapped_column(ForeignKey("proxies.id", ondelete="CASCADE"), index=True)
    run_id: Mapped[int | None] = mapped_column(ForeignKey("test_runs.id", ondelete="SET NULL"), nullable=True)
    tested_at: Mapped[dt.datetime] = mapped_column(UTCDateTime, default=utcnow, index=True)
    kind: Mapped[str] = mapped_column(String(24), index=True)  # connection|protocol|latency|stability|throughput|privacy
    success: Mapped[bool] = mapped_column(Boolean, default=False)
    error_code: Mapped[str | None] = mapped_column(String(48), nullable=True)
    error_detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    connect_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    ttfb_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    total_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    throughput_kbps: Mapped[float | None] = mapped_column(Float, nullable=True)
    exit_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    verdict: Mapped[str | None] = mapped_column(String(32), nullable=True)
    raw_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)


class StateChange(Base):
    __tablename__ = "state_changes"

    id: Mapped[int] = mapped_column(primary_key=True)
    proxy_id: Mapped[int] = mapped_column(ForeignKey("proxies.id", ondelete="CASCADE"), index=True)
    changed_at: Mapped[dt.datetime] = mapped_column(UTCDateTime, default=utcnow, index=True)
    from_status: Mapped[str] = mapped_column(String(24))
    to_status: Mapped[str] = mapped_column(String(24))
    reason: Mapped[str] = mapped_column(String(200), default="")


class LogEntry(Base):
    __tablename__ = "logs"

    id: Mapped[int] = mapped_column(primary_key=True)
    ts: Mapped[dt.datetime] = mapped_column(UTCDateTime, default=utcnow, index=True)
    log_type: Mapped[str] = mapped_column(String(24), index=True)  # import|test|error|source_update|admin
    level: Mapped[str] = mapped_column(String(12), default="info")
    message: Mapped[str] = mapped_column(Text)
    detail: Mapped[dict | None] = mapped_column(JSON, nullable=True)


class ShardState(Base):
    """Checkpoint per (run, shard) so a killed job resumes instead of restarting."""

    __tablename__ = "shard_state"
    __table_args__ = (UniqueConstraint("run_key", "shard_index", name="uq_shard_run"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    run_key: Mapped[str] = mapped_column(String(64), index=True)
    shard_index: Mapped[int] = mapped_column(Integer)
    cursor_id: Mapped[int] = mapped_column(Integer, default=0)
    done_count: Mapped[int] = mapped_column(Integer, default=0)
    updated_at: Mapped[dt.datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)


Index("ix_proxies_status_score", Proxy.status, Proxy.score)
Index("ix_results_proxy_kind", TestResult.proxy_id, TestResult.kind, TestResult.tested_at)
