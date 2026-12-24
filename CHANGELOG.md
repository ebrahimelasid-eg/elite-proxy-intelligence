## 2026-12-24 - scale probe run, tier-2 survival, dashboard honesty pass

- Scale probe: 274,369 candidates, one 262 KB transfer each, 50 KB/s bar.
  1,968 reachable, 1,043 full transfer, 194 at >=50 KB/s, 39 at >=100 KB/s.
- Imported as its own run record (mode `scale_probe`, kind `scale_probe`) with a
  per-row reason. A one-shot probe never sets `dead`; that verdict stays with
  retried tests.
- Tier 2 on the 194 survivors: 81 passed all three samples at 50 KB/s, 19 at
  100 KB/s, 88 could not complete a repeat sample.
- Dashboard: engine probes, scale probes, verified alive and verified dead are
  now separate tiles with their own wording; success rate is alive/(alive+dead).
- Pending Review and Elite rows carry the source-trust reason per row.

# Changes

## 2026-12-24 - second validation tier: alive is not browser-usable

Measured on the 9Hits proxy pool: of 8 proxies that passed our first check (a completed
HTTPS request to the echo Worker returning a different exit IP), 0 passed a browser-grade
check. Their throughput was 25.4 and 90.3 KB/s at best, three failed the bulk transfer and
two failed the TLS handshake outright.

**The two tiers** - `config/settings.py` (`browser_usable`), `core/validation_engine.py`
- `alive`: the connection, protocol, latency, stability, throughput and privacy probes ran
  and the proxy answered. Unchanged meaning, unchanged count.
- `browser_usable`: additionally requires a completed bulk transfer at or above
  `min_throughput_kbps` (default 100 KB/s) and stability at or above `min_stability_pct`
  (default 80%). `require_verified_privacy` adds the privacy verdict as a third condition.
- Both numbers are reported side by side in `RunStats.as_dict()` (`passed`, `browser_usable`)
  and stored per proxy in `proxies.browser_usable` / `proxies.browser_usable_reason`, with
  the reason kept when the bar is missed (`throughput_below_bar`, `stability_below_bar`,
  `throughput_failed`, `stability_failed`, `privacy_unverified`).
- Existing rows migrate in place: `ALTER TABLE proxies ADD COLUMN browser_usable BOOLEAN
  DEFAULT 0` and `browser_usable_reason VARCHAR(64)`. Nothing is dropped or rebuilt.

**Why it matters** - a pool fed on "alive" proxies looks populated and delivers nothing: the
9Hits Viewer stalled on all three sessions it was given. The stricter tier is what decides
whether a pool is worth using at all.

## 2026-12-24 - source acceptance policy, two separate scores, data preservation

Requested by the operator: a missing licence file is not proof that a source is unlawful,
and a technically working proxy is not proof that using it is lawful.

**Source acceptance (four categories)** - `config/source_policy.yaml`, `core/trust_engine.py`
- `licensed_trusted`: a licence that permits this use, or written permission (MADEVAL MIT,
  monosans MIT).
- `public_open`: public and open, owner states the data may be used (Skillter/ProxyGather:
  README invites integration of the published lists).
- `review_required`: terms unclear or restrictive. Data is collected and preserved, marked
  pending review, and never promoted to Elite until the question is settled
  (Vann-Dev/proxy-list: README restricts use to "learning and testing"; r00tee/Proxy-List:
  no terms at all).
- `excluded`: proven stolen, breached or collected without permission. Nothing is in this
  class today; the adapter refuses to fetch an excluded source.

**Two scores, kept apart**
- Technical quality (existing 0-100 score): latency, stability, throughput, protocol,
  anonymity, sample count.
- Source trust (new, 0-100): clarity of terms (40), verified permission (25), recency (20),
  source reliability (15). Computed in `core/trust_engine.py`, stored on the source.
- `core/scoring_engine.is_elite()` now takes `source_trust_status` and refuses Elite while a
  proxy's only sources are pending review. A trusted source never inflates technical quality.

**Data preservation**
- New columns are added in place by `Repository.ensure_columns()`; no table is dropped or
  rebuilt, and existing rows keep their results.
- `Repository.recompute_proxy_trust()` derives each proxy's trust state from all of its
  sources: `settled`, `pending` or `excluded`.
- Backup taken before any change: `data/backups/proxies-20261224T000544Z.sqlite`
  (132 MB, sha256 e97e25049478d0d1f767ad7d0b8d9ef4...). Restore by copying it back to
  `data/proxies.sqlite` (stop any running job first).
- No ceiling on accepted proxies: the count is whatever collection, testing and scoring give.

**Tests**: 65 passing, including the four categories, the Elite trust gate, and the
derivation of a proxy's trust state from its sources.
