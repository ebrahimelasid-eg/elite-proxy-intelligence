"""Runtime settings for ELITE PROXY INTELLIGENCE.

Every tunable lives here so a GitHub Actions run is configured by environment
variables and a YAML file, never by editing code.

NOTE ON SCORING WEIGHTS
-----------------------
The user's specification arrived in five Telegram messages; the one carrying
section 7 (quality-score weights) never reached us.  The weights below are
therefore PROVISIONAL and marked TODO.  They are honest defaults, they are
tested, and they are overridable from ``config/weights.yaml`` so the real
numbers can be dropped in without touching code.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, Optional

import yaml
from pydantic import BaseModel, Field

ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = ROOT / "config"
DATA_DIR = Path(os.environ.get("ELITE_DATA_DIR", ROOT / "data"))
DOCS_DATA_DIR = Path(os.environ.get("ELITE_DOCS_DATA_DIR", ROOT / "docs" / "data"))


class Weights(BaseModel):
    """Weights that sum to 100.  PROVISIONAL - see module docstring (TODO: spec section 7)."""

    latency: float = 30.0
    stability: float = 30.0
    throughput: float = 20.0
    privacy: float = 15.0
    protocol: float = 5.0

    def total(self) -> float:
        return self.latency + self.stability + self.throughput + self.privacy + self.protocol


class Thresholds(BaseModel):
    """Gate values used by the classifier."""

    latency_full_ms: float = 200.0      # score is maximal at or below this
    latency_zero_ms: float = 5000.0     # score is zero at or above this
    throughput_full_kbps: float = 2000.0
    elite_min_score: float = 70.0
    elite_max_latency_ms: float = 1500.0
    elite_min_stability_pct: float = 90.0
    elite_min_samples: int = 3


class ProbeSettings(BaseModel):
    # The echo endpoint must be a server the operator owns.  It is the only
    # target the privacy, latency and throughput tests are allowed to use.
    echo_base_url: str = os.environ.get("ELITE_ECHO_URL", "")
    # shared secret for the echo Worker; the worker refuses /ip and /bytes without it
    echo_secret: str = os.environ.get("ELITE_ECHO_SECRET", "")
    # Fallback used by local development and the test suite only.
    local_echo_url: str = "http://127.0.0.1:8099"
    connect_timeout_s: float = 8.0
    request_timeout_s: float = 12.0
    latency_samples: int = 5
    stability_rounds: int = 3
    stability_interval_s: float = 2.0
    throughput_bytes: int = 262144
    user_agent: str = "EliteProxyIntelligence/1.0 (+github actions run)"

    def endpoint(self) -> str:
        return self.echo_base_url or self.local_echo_url

    def headers(self) -> Dict[str, str]:
        return {"X-Elite-Key": self.echo_secret} if self.echo_secret else {}


class BrowserUsableSettings(BaseModel):
    """Second, stricter tier: a proxy that a real browser could use.

    "Alive" only proves the proxy carried one request.  A browser-grade test
    additionally needs a completed TLS handshake with a verified certificate,
    enough throughput to load a page, and stability across rounds.  Both
    numbers are kept: a proxy can be alive and not browser-usable.
    """

    min_throughput_kbps: float = 100.0
    min_stability_pct: float = 80.0
    require_verified_privacy: bool = False


class EngineSettings(BaseModel):
    concurrency: int = Field(default=50, ge=1, le=500)
    batch_size: int = Field(default=500, ge=10, le=20000)
    checkpoint_every: int = Field(default=250, ge=10)
    max_retries: int = Field(default=2, ge=0, le=5)
    backoff_base_s: float = 0.5
    rate_limit_per_second: float = 0.0  # 0 = disabled
    shard_index: int = 0
    shard_count: int = 1
    max_candidates: int = 0  # 0 = no cap
    revalidate_after_hours: int = 24
    stability_ttl_hours: int = 24


class Settings(BaseModel):
    engine: EngineSettings = EngineSettings()
    probe: ProbeSettings = ProbeSettings()
    browser_usable: BrowserUsableSettings = BrowserUsableSettings()
    weights: Weights = Weights()
    thresholds: Thresholds = Thresholds()
    sources_file: Path = CONFIG_DIR / "sources.yaml"
    blocklist_file: Path = CONFIG_DIR / "blocklist.yaml"
    policy_file: Path = CONFIG_DIR / "source_policy.yaml"
    weights_file: Path = CONFIG_DIR / "weights.yaml"
    db_path: Path = DATA_DIR / "proxies.sqlite"
    docs_data_dir: Path = DOCS_DATA_DIR

    # ------------------------------------------------------------------ load
    @classmethod
    def load(cls, env: Optional[Dict[str, str]] = None) -> "Settings":
        env = dict(os.environ if env is None else env)
        s = cls()

        def _int(name: str, default: int) -> int:
            raw = env.get(name)
            try:
                return int(raw) if raw not in (None, "") else default
            except ValueError:
                return default

        s.engine.concurrency = _int("ELITE_CONCURRENCY", s.engine.concurrency)
        s.engine.shard_index = _int("ELITE_SHARD_INDEX", s.engine.shard_index)
        s.engine.shard_count = max(1, _int("ELITE_SHARD_COUNT", s.engine.shard_count))
        s.engine.max_candidates = _int("ELITE_MAX_CANDIDATES", s.engine.max_candidates)
        s.engine.checkpoint_every = _int("ELITE_CHECKPOINT_EVERY", s.engine.checkpoint_every)
        if env.get("ELITE_ECHO_URL"):
            s.probe.echo_base_url = env["ELITE_ECHO_URL"]
        if env.get("ELITE_ECHO_SECRET"):
            s.probe.echo_secret = env["ELITE_ECHO_SECRET"]
        if env.get("ELITE_DB_PATH"):
            s.db_path = Path(env["ELITE_DB_PATH"])
        if env.get("ELITE_WEIGHTS_FILE"):
            s.weights_file = Path(env["ELITE_WEIGHTS_FILE"])

        if s.weights_file.exists():
            raw = yaml.safe_load(s.weights_file.read_text(encoding="utf-8")) or {}
            if isinstance(raw, dict) and raw.get("weights"):
                s.weights = Weights(**raw["weights"])
                if raw.get("thresholds"):
                    s.thresholds = Thresholds(**{**s.thresholds.model_dump(), **raw["thresholds"]})
        return s


def load_settings(env: Optional[Dict[str, str]] = None) -> Settings:
    return Settings.load(env)
