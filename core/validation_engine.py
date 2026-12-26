"""Validation engine: bounded-concurrency probing with checkpoints.

Spec section 6 and 12: only proxies the operator may test, only against an
endpoint the operator owns, bounded concurrency, timeouts, retry with backoff,
rate limiting, checkpointing so a killed job resumes instead of restarting.
"""
from __future__ import annotations

import asyncio
import datetime as dt
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from config.settings import Settings
from core.address import ProxyAddress
from core.scoring_engine import Metrics, ScoringEngine
from security.secrets_manager import SecretsManager
from testing.connection_tests import protocol_test
from testing.latency_tests import latency_test
from testing.privacy_tests import fetch_own_ip, privacy_test
from testing.stability_tests import stability_test
from testing.throughput_tests import throughput_test


def settings_secret(settings) -> str:
    return getattr(settings.probe, "echo_secret", "") or ""


@dataclass
class RunStats:
    tested: int = 0
    passed: int = 0
    failed: int = 0
    skipped: int = 0
    elite: int = 0
    browser_usable: int = 0
    anonymous: int = 0
    transparent: int = 0
    privacy_unknown: int = 0
    errors: Dict[str, int] = field(default_factory=dict)
    started_at: float = field(default_factory=time.time)

    def as_dict(self) -> dict:
        elapsed = max(0.001, time.time() - self.started_at)
        return {
            "tested": self.tested, "passed": self.passed, "failed": self.failed,
            "skipped": self.skipped, "elite": self.elite, "anonymous": self.anonymous,
            "browser_usable": self.browser_usable,
            "transparent": self.transparent, "privacy_unknown": self.privacy_unknown,
            "errors": dict(sorted(self.errors.items())),
            "elapsed_s": round(elapsed, 1),
            "probes_per_hour": round(self.tested / elapsed * 3600, 1) if self.tested else 0.0,
        }


def browser_usable_check(throughput, stability, privacy, cfg) -> tuple:
    """Second, stricter tier on top of "alive".

    Returns (usable, reason).  A proxy is browser-usable only when the bulk
    transfer completed above the throughput bar and the rounds stayed stable;
    optionally the privacy verdict must also be verified.  "Alive" keeps its
    own meaning and its own count: both numbers are reported side by side.
    """
    if not getattr(throughput, "success", False):
        return False, "throughput_failed"
    if (getattr(throughput, "kbps", 0) or 0) < cfg.min_throughput_kbps:
        return False, "throughput_below_bar"
    if not getattr(stability, "success", False):
        return False, "stability_failed"
    if (getattr(stability, "stability_pct", 0) or 0) < cfg.min_stability_pct:
        return False, "stability_below_bar"
    if cfg.require_verified_privacy and getattr(privacy, "verdict", "") != "verified_anonymous":
        return False, "privacy_unverified"
    return True, None


class ValidationEngine:
    def __init__(self, repository, settings: Settings, secrets: Optional[SecretsManager] = None,
                 progress: Optional[Callable[[RunStats], None]] = None):
        self.repo = repository
        self.settings = settings
        self.secrets = secrets or SecretsManager()
        self.scoring = ScoringEngine(settings.weights, settings.thresholds)
        self.stats = RunStats()
        self.progress = progress
        self.stop_requested = asyncio.Event()
        self.own_ip: Optional[str] = None
        self._rate_lock = asyncio.Lock()
        self._next_slot = 0.0
        # A failed probe records the failure but does not decide "dead" on its
        # own.  Verdicts are applied only once the run is known to have finished,
        # so a cancelled or timed-out run can never write a dead verdict.
        self._pending_dead: Dict[int, str] = {}

    # ------------------------------------------------------------------ setup
    async def prepare(self) -> bool:
        """Fetch the operator's own IP once; privacy tests need it."""
        endpoint = self.settings.probe.endpoint()
        self.own_ip = await fetch_own_ip(endpoint, secret=settings_secret(self.settings))
        if self.own_ip is None:
            self.repo.log("error", "echo endpoint unreachable; privacy classification will be "
                                   "privacy_unknown for this run",
                          level="error", detail={"endpoint": endpoint})
            return False
        self.repo.log("test", f"privacy baseline: own IP {self.own_ip}",
                      detail={"endpoint": endpoint})
        return True

    async def _rate_limit(self) -> None:
        rps = self.settings.engine.rate_limit_per_second
        if rps <= 0:
            return
        async with self._rate_lock:
            now = time.monotonic()
            wait = self._next_slot - now
            if wait > 0:
                await asyncio.sleep(wait)
                now = time.monotonic()
            self._next_slot = max(now, self._next_slot) + 1.0 / rps

    # ------------------------------------------------------------------- main
    async def run(self, run_key: str, limit: int = 0, shard_index: int = 0,
                  shard_count: int = 1, budget_seconds: float = 0) -> dict:
        settings = self.settings
        run_id = self.repo.start_run("full", shard_index, shard_count, {
            "concurrency": settings.engine.concurrency,
            "endpoint": settings.probe.endpoint(),
            "shard": f"{shard_index}/{shard_count}",
            "limit": limit,
        })
        await self.prepare()
        checkpoint = self.repo.shard_checkpoint(run_key, shard_index) or {"cursor_id": 0, "done_count": 0}
        cursor = int(checkpoint["cursor_id"])
        done = int(checkpoint["done_count"])
        target = limit or settings.engine.max_candidates
        sem = asyncio.Semaphore(max(1, settings.engine.concurrency))
        batch_size = settings.engine.batch_size
        processed = 0
        started = time.time()
        budget_hit = False
        wrapped = False

        while True:
            if self.stop_requested.is_set():
                self.repo.log("test", f"run stopped on request after {self.stats.tested} proxies",
                              level="warning")
                break
            if target and processed >= target:
                break
            # A run has to end inside the job that runs it. The budget is a
            # deliberate finish, not a failure: the probes it made are real, so
            # its verdicts stand and the run can publish.
            if budget_seconds and time.time() - started >= budget_seconds:
                budget_hit = True
                self.repo.log("test", f"run budget reached after {self.stats.tested} proxies",
                              detail={"budget_seconds": budget_seconds})
                break
            take = batch_size if not target else min(batch_size, target - processed)
            rows = self.repo.next_candidates(take, shard_index, shard_count, after_id=cursor)
            if not rows and cursor > 0 and not wrapped:
                # end of the eligible list: start a new pass from the beginning
                # instead of stopping, so a run that outlives one pass keeps going
                self.repo.log("test", "reached the end of the eligible list; starting a new pass")
                cursor = 0
                wrapped = True
                self.repo.save_shard_checkpoint(run_key, shard_index, cursor, done)
                continue
            if not rows:
                break
            tasks = [asyncio.create_task(self._probe_one(row, run_id, sem)) for row in rows]
            await asyncio.gather(*tasks)
            cursor = rows[-1]["id"]
            processed += len(rows)
            done += len(rows)
            self.repo.save_shard_checkpoint(run_key, shard_index, cursor, done)
            if self.progress:
                self.progress(self.stats)

        complete = processed > 0 and not self.stop_requested.is_set()
        pending = len(self._pending_dead)
        dead_applied = self._apply_dead_verdicts(run_id) if complete else 0
        # _apply_dead_verdicts empties the buffer, so count before it runs
        withheld = 0 if complete else pending
        if withheld:
            self.repo.log(
                "test",
                f"run {run_id} did not finish: {withheld} dead verdicts withheld "
                f"(failures recorded, status left unchanged)",
                level="warning", detail={"run_id": run_id, "withheld": withheld})
        note = "complete" if complete else "stopped early / no candidates"
        if budget_hit:
            note = f"complete; budget of {int(budget_seconds)}s reached after {self.stats.tested} proxies"
        if withheld:
            note += f"; {withheld} dead verdicts withheld"
        self.repo.finish_run(run_id, self.stats.tested, self.stats.passed, self.stats.failed,
                             self.stats.skipped, notes=note, complete=complete)
        return {"run_id": run_id, **self.stats.as_dict(), "complete": complete,
                "dead_applied": dead_applied, "dead_withheld": withheld,
                "shard": f"{shard_index}/{shard_count}", "cursor": cursor}

    # --------------------------------------------------------------- per proxy
    async def _probe_one(self, row: dict, run_id: int, sem: asyncio.Semaphore) -> None:
        async with sem:
            if self.stop_requested.is_set():
                self.stats.skipped += 1
                return
            await self._rate_limit()
            try:
                await self._probe_pipeline(row, run_id)
            except Exception as exc:  # noqa: BLE001 - one bad proxy must not kill the run
                self.stats.failed += 1
                self.stats.errors[type(exc).__name__] = self.stats.errors.get(type(exc).__name__, 0) + 1
                # A probe that blew up is not a verdict, but it must not be retried
                # in the same run either: mark it tested and move its next attempt out.
                now = dt.datetime.now(dt.timezone.utc)
                self.repo.apply_outcome(row["id"], {
                    "last_error_code": type(exc).__name__[:40],
                    "last_tested_at": now,
                    "next_eligible_at": now + dt.timedelta(
                        hours=self.settings.engine.revalidate_after_hours),
                }, reason=f"probe error: {type(exc).__name__}")
                self.repo.log("error", f"probe failed for proxy {row['id']}: {exc}", level="error")

    async def _probe_pipeline(self, row: dict, run_id: int) -> None:
        settings = self.settings
        endpoint = settings.probe.endpoint()
        username = password = None
        if row.get("username_enc"):
            try:
                username = self.secrets.decrypt(row["username_enc"])
                password = self.secrets.decrypt(row.get("password_enc"))
            except Exception:  # noqa: BLE001 - a broken secret must not stop the run
                username = password = None
        addr = ProxyAddress(protocol=row["protocol"] if row["protocol"] != "unknown" else "http",
                            host=row["host"], port=row["port"],
                            username=username, password=password)
        self.stats.tested += 1

        headers = settings.probe.headers()
        working_protocol, res = await protocol_test(
            addr, endpoint, timeout=settings.probe.request_timeout_s,
            connect_timeout=settings.probe.connect_timeout_s, declared=row["protocol"],
            headers=headers)
        self.repo.record_result(row["id"], run_id, "connection", bool(res and res.ok),
                                error_code=(res.error_code if res else "NO_ATTEMPT"),
                                error_detail=(res.error_detail if res else None),
                                connect_ms=(res.connect_ms if res else None),
                                ttfb_ms=(res.ttfb_ms if res else None),
                                total_ms=(res.total_ms if res else None),
                                raw=(res.json() if res else None))
        if not res or not res.ok:
            code = res.error_code if res else "NO_ATTEMPT"
            self.stats.failed += 1
            self.stats.errors[code] = self.stats.errors.get(code, 0) + 1
            self._mark_dead(row, code)
            return

        live = ProxyAddress(protocol=working_protocol or addr.protocol, host=addr.host,
                            port=addr.port, username=username, password=password)
        self.repo.record_result(row["id"], run_id, "protocol", True,
                                raw={"detected": live.protocol, "declared": row["protocol"]})

        latency = await latency_test(live, endpoint, samples=settings.probe.latency_samples,
                                     timeout=settings.probe.request_timeout_s,
                                     connect_timeout=settings.probe.connect_timeout_s,
                                     headers=headers)
        self.repo.record_result(row["id"], run_id, "latency", latency.success,
                                total_ms=latency.median_ms,
                                raw={"samples_ms": latency.raw_samples_ms,
                                     "excluded": latency.excluded, "p95": latency.p95_ms})

        stability = await stability_test(live, endpoint, rounds=settings.probe.stability_rounds,
                                         interval_s=settings.probe.stability_interval_s,
                                         timeout=settings.probe.request_timeout_s,
                                         connect_timeout=settings.probe.connect_timeout_s,
                                         headers=headers)
        self.repo.record_result(row["id"], run_id, "stability", stability.success,
                                raw={"rounds": stability.rounds, "successes": stability.successes,
                                     "stability_pct": stability.stability_pct,
                                     "error_codes": stability.error_codes})

        throughput = await throughput_test(live, endpoint, size_bytes=settings.probe.throughput_bytes,
                                           timeout=settings.probe.request_timeout_s,
                                           connect_timeout=settings.probe.connect_timeout_s,
                                           headers=headers)
        self.repo.record_result(row["id"], run_id, "throughput", throughput.success,
                                throughput_kbps=throughput.kbps,
                                raw={"bytes": throughput.bytes_received,
                                     "duration_ms": throughput.duration_ms})

        privacy = await privacy_test(live, endpoint, self.own_ip,
                                     timeout=settings.probe.request_timeout_s,
                                     connect_timeout=settings.probe.connect_timeout_s,
                                     secret=settings.probe.echo_secret)
        self.repo.record_result(row["id"], run_id, "privacy", privacy.success,
                                exit_ip=privacy.exit_ip, verdict=privacy.verdict,
                                raw={"detail": privacy.detail,
                                     "leaked": privacy.leaked_headers,
                                     "identifying": privacy.identifying_headers})

        metrics = Metrics(latency_ms=latency.median_ms, stability_pct=stability.stability_pct,
                          throughput_kbps=throughput.kbps, anonymity=privacy.verdict,
                          protocol=live.protocol, samples=len(latency.samples_ms))
        breakdown = self.scoring.score(metrics)
        elite = self.scoring.is_elite(metrics, breakdown,
                                      source_trust_status=row.get("source_trust_status", "pending"))
        usable, usable_reason = browser_usable_check(
            throughput, stability, privacy, settings.browser_usable)

        fields = {
            "protocol": live.protocol,
            "address": f"{live.host}:{live.port}",
            "status": "alive",
            "anonymity": privacy.verdict,
            "score": breakdown.total,
            "latency_ms_mean": latency.mean_ms,
            "latency_ms_median": latency.median_ms,
            "latency_ms_p95": latency.p95_ms,
            "stability_pct": stability.stability_pct,
            "throughput_kbps": throughput.kbps,
            "samples": len(latency.samples_ms),
            "exit_ip": privacy.exit_ip,
            "last_tested_at": dt.datetime.now(dt.timezone.utc),
            "next_eligible_at": dt.datetime.now(dt.timezone.utc) + dt.timedelta(
                hours=settings.engine.revalidate_after_hours),
            "consecutive_failures": 0,
            "last_error_code": None,
            "browser_usable": usable,
            "browser_usable_reason": usable_reason,
        }
        self.repo.apply_outcome(row["id"], fields, reason="validation passed")
        self.stats.passed += 1
        if usable:
            self.stats.browser_usable += 1
        if elite:
            self.stats.elite += 1
        elif privacy.verdict == "verified_anonymous":
            self.stats.anonymous += 1
        elif privacy.verdict == "transparent":
            self.stats.transparent += 1
        else:
            self.stats.privacy_unknown += 1
        self.repo.log("test", f"alive {live.display} score={breakdown.total:.1f} "
                              f"privacy={privacy.verdict} "
                              f"browser_usable={usable}",
                      detail={"proxy_id": row["id"], "breakdown": breakdown.as_dict(),
                              "elite": elite, "browser_usable": usable,
                              "browser_usable_reason": usable_reason})

    def _mark_dead(self, row: dict, code: str) -> None:
        """Record a failed probe without deciding the proxy is dead.

        The failure itself is written immediately - error code, timestamp, next
        eligible time, consecutive failure count - so nothing is lost and the
        address stays re-testable.  The dead verdict is buffered and applied by
        _apply_dead_verdicts only if the run finishes.
        """
        self._pending_dead[row["id"]] = code
        failures = int(row.get("consecutive_failures") or 0) + 1
        now = dt.datetime.now(dt.timezone.utc)
        self.repo.apply_outcome(row["id"], {
            "last_error_code": code,
            "last_tested_at": now,
            "next_eligible_at": now + dt.timedelta(
                hours=self.settings.engine.revalidate_after_hours),
            "consecutive_failures": failures,
        }, reason=f"connection failed: {code}")

    def _apply_dead_verdicts(self, run_id: int) -> int:
        """Apply the buffered dead verdicts for a run that finished."""
        applied = 0
        for proxy_id, code in list(self._pending_dead.items()):
            self.repo.apply_outcome(proxy_id, {
                "status": "dead",
                "score": 0.0,
                "last_error_code": code,
            }, reason=f"run {run_id} finished; connection failed: {code}")
            applied += 1
        self._pending_dead.clear()
        return applied
