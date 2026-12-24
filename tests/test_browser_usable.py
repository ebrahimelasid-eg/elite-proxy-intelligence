"""The second, stricter tier: alive is not the same as browser-usable."""
from types import SimpleNamespace

from config.settings import BrowserUsableSettings
from core.validation_engine import browser_usable_check


def _tp(ok=True, kbps=500.0):
    return SimpleNamespace(success=ok, kbps=kbps)


def _st(ok=True, pct=100.0):
    return SimpleNamespace(success=ok, stability_pct=pct)


def _pv(verdict="verified_anonymous"):
    return SimpleNamespace(verdict=verdict)


def test_fast_and_stable_is_browser_usable():
    usable, reason = browser_usable_check(_tp(kbps=500), _st(pct=100), _pv(), BrowserUsableSettings())
    assert usable is True
    assert reason is None


def test_alive_but_slow_is_not_browser_usable():
    # This is the case the 9hits pool exposed: the proxy answers, but far too
    # slowly for a browser.  It stays "alive"; it does not become usable.
    usable, reason = browser_usable_check(_tp(kbps=25.4), _st(pct=100), _pv(), BrowserUsableSettings())
    assert usable is False
    assert reason == "throughput_below_bar"


def test_failed_bulk_transfer_is_not_browser_usable():
    usable, reason = browser_usable_check(_tp(ok=False, kbps=0), _st(), _pv(), BrowserUsableSettings())
    assert usable is False
    assert reason == "throughput_failed"


def test_unstable_is_not_browser_usable():
    usable, reason = browser_usable_check(_tp(kbps=900), _st(pct=40), _pv(), BrowserUsableSettings())
    assert usable is False
    assert reason == "stability_below_bar"


def test_privacy_bar_is_optional_but_enforced_when_asked():
    cfg = BrowserUsableSettings(require_verified_privacy=True)
    usable, reason = browser_usable_check(_tp(kbps=900), _st(pct=100), _pv("transparent"), cfg)
    assert usable is False and reason == "privacy_unverified"

    cfg_off = BrowserUsableSettings()
    usable_off, _ = browser_usable_check(_tp(kbps=900), _st(pct=100), _pv("transparent"), cfg_off)
    assert usable_off is True


def test_stats_keep_both_numbers():
    from core.validation_engine import RunStats

    stats = RunStats(tested=8, passed=8, browser_usable=0)
    d = stats.as_dict()
    assert d["passed"] == 8 and d["browser_usable"] == 0
