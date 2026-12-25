/* Elite Proxy Intelligence - static dashboard.
 * Reads data/results.json, data/meta.json and data/logs/*.jsonl that the engine
 * publishes. No framework, no build step: it has to open on a phone. */
'use strict';

const state = { results: null, meta: null, logs: {} };

const $ = (sel) => document.querySelector(sel);
const fmt = (n) => (n === null || n === undefined ? '—' : Number(n).toLocaleString());
const pct = (n) => (n === null || n === undefined ? '—' : Number(n).toFixed(2) + '%');

function esc(value) {
  return String(value === null || value === undefined ? '' : value)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function table(rows, columns) {
  if (!rows || !rows.length) return '<p class="hint">Nothing to show yet.</p>';
  const head = columns.map((c) => `<th>${esc(c.label)}</th>`).join('');
  const body = rows.map((row) => '<tr>' + columns.map((c) => {
    const raw = typeof c.value === 'function' ? c.value(row) : row[c.key];
    const cls = c.cls ? ` class="${c.cls(raw, row)}"` : '';
    return `<td${cls}>${esc(raw)}</td>`;
  }).join('') + '</tr>').join('');
  return `<table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>`;
}

async function loadJson(path) {
  const response = await fetch(path, { cache: 'no-store' });
  if (!response.ok) throw new Error(`${path}: HTTP ${response.status}`);
  return response.json();
}

async function loadAll() {
  try {
    state.results = await loadJson('data/results.json');
  } catch (error) {
    document.getElementById('generated').textContent = 'No results published yet (' + error.message + ')';
    return;
  }
  try { state.meta = await loadJson('data/meta.json'); } catch (error) { state.meta = null; }
  renderDashboard();
  renderSources();
  renderProviders();
  renderTesting();
  renderFilters();
  renderElite();
  renderPending();
}

function renderCoverage() {
  const el = document.getElementById('coverage-banner');
  if (!el) return;
  const counts = state.results.counts || {};
  const cov = counts.coverage || {};
  if (!cov.partial) { el.innerHTML = ''; el.hidden = true; return; }
  el.hidden = false;
  el.innerHTML = '<strong>Partial data.</strong> ' + esc(fmt(cov.tested)) + ' of '
    + esc(fmt(cov.candidates_total)) + ' candidates tested ('
    + esc(String(cov.coverage_pct)) + '%). ' + esc(fmt(cov.untested))
    + ' have never been tested, so the alive and dead counts below cover only the tested part.';
}

function renderDashboard() {
  const counts = state.results.counts || {};
  renderCoverage();
  const cards = [
    ['Candidates imported', fmt(counts.candidates_total), 'unique addresses in the database'],
    ['Coverage', pct(counts.coverage_pct), counts.partial ? 'partial: some addresses never tested' : 'every candidate tested'],
    ['Engine probes', fmt(counts.engine_probes), 'full pipeline: connection, latency, stability, privacy'],
    ['Scale probes', fmt(counts.scale_tested), 'one fast transfer each, not a dead verdict'],
    ['Verified alive', fmt(counts.verified_alive), 'carried a full transfer'],
    ['Verified dead', fmt(counts.verified_dead), 'failed after retries'],
    ['Privacy passed', fmt(counts.privacy_passed), 'elite + anonymous'],
    ['Elite', fmt(counts.elite), 'every gate, including source trust'],
    ['Success rate', pct(counts.success_rate_pct), counts.success_rate_pct === null ? 'no dead verdicts yet, so no rate' : 'alive / (alive + dead)'],
    ['Mean latency', counts.avg_latency_ms ? counts.avg_latency_ms + ' ms' : '—', 'median of samples, alive only'],
    ['Mean stability', counts.avg_stability_pct ? counts.avg_stability_pct + ' %' : '—', 'across alive'],
  ];
  $('#stat-cards').innerHTML = cards.map(([k, v, n]) =>
    `<div class="card"><div class="k">${esc(k)}</div><div class="v">${esc(v)}</div><div class="n">${esc(n)}</div></div>`
  ).join('');

  const generated = state.results.generated_at || '';
  const run = state.results.run || {};
  document.getElementById('generated').textContent =
    'generated ' + (generated ? new Date(generated).toLocaleString() : '—') +
    (run.shard ? ' · shard ' + run.shard : '');

  const sources = (state.results.sources || []).filter((s) => s.kind === 'github_list');
  $('#dash-sources').innerHTML = table(sources, [
    { label: 'Source', key: 'key' },
    { label: 'Status', key: 'last_status', cls: (v) => (v === 'ok' ? 'ok' : v === 'blocked' ? 'warn' : 'bad') },
    { label: 'Unique', value: (r) => fmt(r.unique_contributed) },
    { label: 'Licence', key: 'license' },
  ]);

  $('#dash-elite').innerHTML = table((state.results.elite || []).slice(0, 8), [
    { label: 'Address', value: (r) => r.address, cls: () => 'mono' },
    { label: 'Protocol', key: 'protocol' },
    { label: 'Score', value: (r) => r.score },
    { label: 'Latency', value: (r) => (r.latency_ms_median ? r.latency_ms_median + ' ms' : '—') },
  ]);
}

function renderSources() {
  const rows = (state.results.sources || []);
  $('#sources-table').innerHTML = table(rows, [
    { label: 'Key', key: 'key' },
    { label: 'Kind', key: 'kind' },
    { label: 'Status', key: 'last_status', cls: (v) => (v === 'ok' ? 'ok' : v === 'blocked' ? 'warn' : 'bad') },
    { label: 'Licence', value: (r) => `${r.license} (${r.license_status})` },
    { label: 'Candidates seen', value: (r) => fmt(r.candidates_seen) },
    { label: 'Unique', value: (r) => fmt(r.unique_contributed) },
    { label: 'Last fetch', value: (r) => (r.last_fetch_at ? new Date(r.last_fetch_at).toLocaleString() : '—') },
    { label: 'Reason', value: (r) => r.last_error || '' },
  ]);
}

function renderProviders() {
  const rows = state.results.providers || [];
  $('#providers-table').innerHTML = rows.length
    ? table(rows, [
        { label: 'Provider', value: (r) => r.name || r.key },
        { label: 'Status', value: (r) => r.status || 'unknown',
          cls: (v) => (v === 'ok' ? 'ok' : v === 'error' ? 'bad' : 'warn') },
        { label: 'Reason', value: (r) => r.reason || r.error || '' },
        { label: 'Docs', value: (r) => r.docs_url || '' },
      ])
    : '<p class="hint">No provider state published yet.</p>';
}

function renderTesting() {
  const counts = state.results.counts || {};
  const run = state.results.run || {};
  const cards = [
    ['Engine probes (all runs)', fmt(counts.engine_probes), 'connection, latency, stability, privacy'],
    ['Scale probes (all runs)', fmt(counts.scale_probes), 'one fast transfer each'],
    ['This run tested', fmt(run.tested !== undefined ? run.tested : 0), ''],
    ['Passed', fmt(run.passed), ''],
    ['Failed', fmt(run.failed), ''],
    ['Elapsed', run.elapsed_s ? run.elapsed_s + ' s' : '—', ''],
    ['Probes/hour', run.probes_per_hour ? fmt(run.probes_per_hour) : '—', 'measured'],
    ['Complete', run.complete === undefined ? '—' : String(run.complete), 'shard finished'],
  ];
  $('#testing-cards').innerHTML = cards.map(([k, v, n]) =>
    `<div class="card"><div class="k">${esc(k)}</div><div class="v">${esc(v)}</div><div class="n">${esc(n)}</div></div>`
  ).join('');

  const errors = (run.errors || {});
  const rows = Object.keys(errors).sort((a, b) => errors[b] - errors[a])
    .map((code) => ({ code, count: errors[code] }));
  $('#testing-errors').innerHTML = rows.length
    ? table(rows, [{ label: 'Error code', key: 'code' }, { label: 'Count', key: 'count' }])
    : '<p class="hint">No failures recorded in this run.</p>';
}

function renderFilters() {
  const filters = state.results.filters || {};
  const fill = (id, values) => {
    const select = document.querySelector(id);
    (values || []).forEach((value) => {
      const option = document.createElement('option');
      option.value = value;
      option.textContent = value;
      select.appendChild(option);
    });
  };
  fill('#f-protocol', filters.protocols);
  fill('#f-country', filters.countries);
  fill('#f-provider', filters.providers);
  ['#f-protocol', '#f-country', '#f-provider', '#f-network', '#f-score', '#f-latency', '#f-stability']
    .forEach((id) => document.querySelector(id).addEventListener('input', renderElite));
}

function currentFilters() {
  return {
    protocol: $('#f-protocol').value,
    country: $('#f-country').value,
    provider: $('#f-provider').value,
    network_type: $('#f-network').value,
    min_score: $('#f-score').value,
    max_latency: $('#f-latency').value,
    min_stability: $('#f-stability').value,
  };
}

function filteredElite() {
  const f = currentFilters();
  return (state.results.elite || []).filter((row) => {
    if (f.protocol && row.protocol !== f.protocol) return false;
    if (f.country && row.country !== f.country) return false;
    if (f.provider && row.provider !== f.provider) return false;
    if (f.network_type && row.network_type !== f.network_type) return false;
    if (f.min_score && Number(row.score) < Number(f.min_score)) return false;
    if (f.max_latency && Number(row.latency_ms_median || 1e9) > Number(f.max_latency)) return false;
    if (f.min_stability && Number(row.stability_pct || 0) < Number(f.min_stability)) return false;
    return true;
  });
}

function renderElite() {
  const rows = filteredElite();
  $('#elite-count').textContent = `${rows.length} shown of ${(state.results.elite || []).length} published`;
  $('#elite-table').innerHTML = table(rows.slice(0, 500), [
    { label: 'Address', value: (r) => r.address, cls: () => 'mono' },
    { label: 'Proto', key: 'protocol' },
    { label: 'Score', value: (r) => r.score },
    { label: 'Latency', value: (r) => (r.latency_ms_median ? r.latency_ms_median : '—') },
    { label: 'P95', value: (r) => (r.latency_ms_p95 ? r.latency_ms_p95 : '—') },
    { label: 'Stab %', value: (r) => (r.stability_pct === null ? '—' : r.stability_pct) },
    { label: 'Country', value: (r) => r.country || '—' },
    { label: 'ASN', value: (r) => r.asn || '—' },
    { label: 'Source trust', value: (r) => r.trust_category || '—' },
    { label: 'Trust basis', value: (r) => r.trust_reason || '—' },
    { label: 'Verified', value: (r) => (r.last_tested_at ? new Date(r.last_tested_at).toLocaleString() : '—') },
  ]);
}

function renderPending() {
  const rows = state.results.pending_review || [];
  const el = document.getElementById('pending-table');
  if (!el) return;
  el.innerHTML = rows.length ? table(rows.slice(0, 500), [
    { label: 'Address', value: (r) => r.address, cls: () => 'mono' },
    { label: 'Proto', key: 'protocol' },
    { label: 'Technical', value: (r) => r.technical_score },
    { label: 'Source trust', value: (r) => r.source_trust_score },
    { label: 'Status', key: 'status' },
    { label: 'Why it is pending', value: (r) => r.trust_reason || 'source trust not settled' },
    { label: 'Last tested', value: (r) => (r.last_tested_at ? new Date(r.last_tested_at).toLocaleString() : 'not tested') },
  ]) : '<p class="hint">Nothing pending review.</p>';
}

function download(filename, text, mime) {
  const blob = new Blob([text], { type: mime || 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function exportElite(kind) {
  const rows = filteredElite();
  if (kind === 'json') {
    download('elite.json', JSON.stringify({ generated_at: new Date().toISOString(), count: rows.length, rows }, null, 2), 'application/json');
  } else if (kind === 'csv') {
    const fields = Object.keys(rows[0] || { address: '' });
    const lines = [fields.join(',')].concat(rows.map((row) =>
      fields.map((key) => `"${String(row[key] === null || row[key] === undefined ? '' : row[key]).replace(/"/g, '""')}"`).join(',')));
    download('elite.csv', lines.join('\n'), 'text/csv;charset=utf-8');
  } else {
    download('elite.txt', rows.map((row) => row.address).join('\n') + '\n');
  }
}

async function renderLogs(type) {
  const path = `data/logs/${type}.jsonl`;
  try {
    if (!state.logs[type]) {
      const response = await fetch(path, { cache: 'no-store' });
      const text = response.ok ? await response.text() : '';
      state.logs[type] = text.split('\n').filter(Boolean).map((line) => {
        try { return JSON.parse(line); } catch (error) { return { message: line }; }
      }).reverse();
    }
  } catch (error) {
    state.logs[type] = [];
  }
  const rows = state.logs[type].slice(0, 300);
  $('#log-table').innerHTML = rows.length
    ? table(rows, [
        { label: 'When', value: (r) => (r.ts ? new Date(r.ts).toLocaleString() : '') },
        { label: 'Level', key: 'level', cls: (v) => (v === 'error' ? 'bad' : v === 'warning' ? 'warn' : '') },
        { label: 'Message', key: 'message' },
      ])
    : '<p class="hint">No entries.</p>';
}

document.querySelectorAll('#tabs button').forEach((button) => {
  button.addEventListener('click', () => {
    document.querySelectorAll('#tabs button').forEach((b) => b.classList.remove('active'));
    document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
    button.classList.add('active');
    document.getElementById('view-' + button.dataset.view).classList.add('active');
  });
});

document.querySelectorAll('#log-tabs button').forEach((button) => {
  button.addEventListener('click', () => {
    document.querySelectorAll('#log-tabs button').forEach((b) => b.classList.remove('active'));
    button.classList.add('active');
    renderLogs(button.dataset.log);
  });
});

document.getElementById('export-json').addEventListener('click', () => exportElite('json'));
document.getElementById('export-csv').addEventListener('click', () => exportElite('csv'));
document.getElementById('export-txt').addEventListener('click', () => exportElite('txt'));

loadAll().then(() => renderLogs('import'));
