# Changes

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
