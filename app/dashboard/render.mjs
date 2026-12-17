import { MINUTE, DAY, MONITOR_MAX_AGE, STATS_MAX_AGE, SCAN_MAX_AGE } from '../shared/common.mjs';
import { advice, count, timeUTC } from '../shared/messages.mjs';
import { rankings, sshMetrics, firewallMetrics, webMetrics, levels } from './metrics.mjs';

const escape = (s) =>
  String(s).replace(
    /[&<>"']/g,
    (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c],
  );
const stamp = (t) => (t ? timeUTC(t) : 'No time available');
const fmt = (n) => Number(n).toLocaleString('en-US');

function url(r, changes, anchor) {
  const params = {
    days: r.days,
    q: r.q,
    level: r.level,
    page: r.page,
    rank: r.rank,
    offset: r.offset,
    ...changes,
  };
  for (const key of Object.keys(params)) if (!params[key]) delete params[key];
  return '/?' + escape(new URLSearchParams(params)) + (anchor ? '#' + anchor : '');
}

function tiles(r, metrics, values) {
  return `<div class="metrics">${metrics
    .map(([key, label]) => {
      const active = r.rank === key;
      const body = `<span>${label}</span><b>${values[key] == null ? '—' : fmt(values[key])}</b>`;
      if (values[key] == null) return `<div class="tile unavailable">${body}</div>`;
      const href = url(r, { rank: active ? '' : key, offset: 0 });
      return `<a class="tile" data-metric="${key}" href="${href}" aria-expanded="${active}">${body}<i aria-hidden="true">${active ? '−' : '+'}</i></a>`;
    })
    .join('')}</div>`;
}

function destination(route) {
  if (!route.path) return route.host ?? 'Unknown';
  if (!route.host || /^https?:\/\//i.test(route.path)) return route.path;
  const prefix = ['http', 'https'].includes(route.scheme) ? route.scheme + '://' : '';
  return prefix + route.host + route.path;
}

function routeDetails(routes) {
  if (!routes?.length) return '<td>—</td>';
  return `<td class="routes"><details><summary>${count(routes.length, 'route')}</summary>
    <div class="targets">${routes
      .map(
        (route) => `<div class="target">
      <code>${escape(route.method ?? '—')} ${escape(destination(route))}</code>
      <small>Upstream · ${escape(route.upstream ?? 'Unknown')}</small>
      <small>${count(route.n, 'response')} · Last seen ${stamp(route.last)}</small>
    </div>`,
      )
      .join('')}</div></details></td>`;
}

function breakdown(
  r,
  rows,
  unit,
  extra = [],
  renderCells = (values) => values.map((v) => `<td>${escape(v)}</td>`).join(''),
) {
  const limit = 25;
  const offset = Math.min(r.offset, Math.max(0, Math.ceil(rows.length / limit) - 1));
  const title = rankings.get(r.rank);
  const nav =
    rows.length > limit
      ? `<nav>
    ${offset ? `<a href="${url(r, { offset: offset - 1 })}">← Previous</a>` : ''}
    ${offset + 1} / ${Math.ceil(rows.length / limit)}
    ${(offset + 1) * limit < rows.length ? `<a href="${url(r, { offset: offset + 1 })}">Next →</a>` : ''}
  </nav>`
      : '';
  return `<section class="breakdown"><div class="line"><b>${title} · ${count(rows.length, 'source')}</b>
    <a href="${url(r, { rank: '', offset: 0 })}">Close ×</a></div>
    ${
      rows.length
        ? `<div class="scroll"><table><thead><tr><th>Source IP</th><th>${unit}</th>${extra.map((h) => `<th>${h}</th>`).join('')}</tr></thead>
    <tbody>${rows
      .slice(offset * limit, (offset + 1) * limit)
      .map(
        ([ip, n, ...rest]) =>
          `<tr><td>${escape(ip)}</td><td>${fmt(n)}</td>${renderCells(rest)}</tr>`,
      )
      .join('')}</tbody></table></div>${nav}`
        : '<small>No matching IPs in this period.</small>'
    }</section>`;
}

function sshPanel(r, now) {
  const data = r.sshStats,
    w = data?.windows?.[r.days];
  const missing = new Set(data?.missing);
  const stale = !w || !Number.isFinite(data.time) || now - data.time > STATS_MAX_AGE;
  const live = (key, flag, yes, no) =>
    !r.last || now - r.last > MONITOR_MAX_AGE || r.failures.includes(key) || flag == null
      ? 'Unknown'
      : flag
        ? yes
        : no;
  const ts = r.tailscale;
  const available = ts && !r.failures.includes('tailscale') && now - ts.time <= MONITOR_MAX_AGE;
  const sessions = available
    ? ts.sessions.filter((s) => s.user && s.time >= now - r.days * DAY && s.time <= now)
    : [];
  const values = { ...w?.totals, tailscale: available ? sessions.length : null };
  for (const [key, , source] of sshMetrics)
    if (source && (missing.has(source) || stale)) values[key] = null;
  let detail = '';
  if (sshMetrics.some(([key]) => key === r.rank)) {
    if (values[r.rank] == null) detail = '<p class="warning">The ranking is unavailable.</p>';
    else if (r.rank === 'tailscale') {
      const ips = new Map();
      for (const s of sessions.sort((a, b) => b.time - a.time)) {
        const ip = s.ip || 'Unknown';
        if (!ips.has(ip)) ips.set(ip, [ip, 0, s.user, stamp(s.time)]);
        ips.get(ip)[1]++;
      }
      detail = breakdown(
        r,
        [...ips.values()].sort((a, b) => b[1] - a[1]),
        'Sessions',
        ['Latest account', 'Last session'],
      );
    } else {
      const rows = (w.sources ?? w.top?.[r.rank] ?? [])
        .filter((row) => row[r.rank] > 0)
        .sort((a, b) => b[r.rank] - a[r.rank] || a.ip.localeCompare(b.ip))
        .map((row) => [row.ip, row[r.rank]]);
      detail = breakdown(r, rows, 'Count');
    }
  }
  const latest = data?.latest;
  return `<article id="ssh"><div class="line"><h2>SSH &amp; Fail2ban</h2></div>
    ${data?.time ? '<small>Statistics age · ' + Math.max(0, Math.floor((now - data.time) / MINUTE)) + ' min</small>' : ''}
    ${!available ? '<p class="warning">Tailscale data unavailable</p>' : ''}
    ${stale ? '<p class="warning">SSH log check overdue</p>' : ''}
    ${missing.size ? `<p class="warning">Incomplete logs · ${[...missing].map(escape).join(', ')}</p>` : ''}
    ${tiles(r, sshMetrics, values)}${detail}
    <details><summary>Service status</summary>
      <div class="sources"><span>TCP 22 · ${live('network', r.sshPort, 'Listening', 'No listener')}</span>
      <span>Fail2ban · ${live('processes', r.fail2banProcess, 'Running', 'Not detected')}</span>
      <span>${stale ? 'Check overdue' : 3 - missing.size + ' of 3 readable'}</span></div>
      <small>OpenSSH log · ${stamp(latest?.auth)}<br>SSH jail · ${latest?.jail ? (latest.started ? 'Started ' : 'Stopped ') + stamp(latest.jail) : 'Unknown'}<br>Checked · ${stamp(data?.time)}</small>
    </details></article>`;
}

function trafficPanel(r, data, now) {
  const w = data?.windows?.[r.days];
  if (!w)
    return '<article id="network"><h2>Network</h2><p class="warning">Report unavailable</p></article>';
  const peak = Math.max(1, ...w.bars);
  const width = (r.days * DAY) / w.bars.length;
  const plot = w.bars
    .map(
      (
        n,
        i,
      ) => `<div class="bucket" title="${stamp(data.time - (w.bars.length - i) * width)} · ${count(n, 'block')}">
    ${n ? `<i class="high" style="height:${(100 * n) / peak}%"></i>` : ''}</div>`,
    )
    .join('');
  const ranks = (title, rows) =>
    `<section><h3>${title}</h3>${rows.map(([label, n]) => `<div class="rank"><span>${escape(label)}</span><b>${fmt(n)}</b></div>`).join('') || '—'}</section>`;
  let detail = '';
  if (firewallMetrics.some(([k]) => k === r.rank) && !data.errors.includes('UFW')) {
    const rows = w.sources
      ?.filter((row) => r.rank === 'all' || row[2] === r.rank)
      .map(([ip, n, group, country]) => [ip, n, country || group]);
    detail = rows
      ? breakdown(r, rows, 'Blocks', ['Country / scope'])
      : '<small>Waiting for source data</small>';
  }
  const webRows = w.byStatus?.[r.rank];
  return `<article id="network"><div class="line"><h2>Network</h2></div>
    ${now - data.time > STATS_MAX_AGE ? '<p class="warning">Traffic report overdue</p>' : ''}
    ${w.omitted || w.unranked ? '<p class="warning">Detail limits reached · ' + fmt(w.omitted) + ' requests without routes · ' + fmt(w.unranked) + ' entries outside IP rankings. Totals include both.</p>' : ''}
    ${data.skipped ? `<p class="warning">${count(data.skipped, 'skipped log entry', 'skipped log entries')}</p>` : ''}
    ${
      data.errors.includes('UFW')
        ? '<p class="warning">Firewall logs incomplete</p>'
        : `
    ${tiles(r, firewallMetrics, { all: w.total, ...w.groups })}${detail}
    <details><summary>Block history, ports &amp; countries</summary>
      <div class="plot">${plot}</div><div class="axis"><small>${stamp(data.time - r.days * DAY).slice(5, 16)}</small><small>${r.days === 1 ? 'Hourly' : 'Daily'} · UTC</small><small>${stamp(data.time).slice(5, 16)}</small></div>
      <div class="rankings">${ranks('Destination ports', w.ports)}${ranks('Countries', w.countries)}</div>
      <small><a href="https://db-ip.com" rel="noreferrer">IP Geolocation by DB-IP</a></small>
    </details>`
    }
    <h3>Nginx Proxy Manager</h3>
    ${
      data.errors.includes('Nginx')
        ? '<p class="warning">Proxy logs incomplete</p>'
        : tiles(r, webMetrics, w.http) +
          (webRows
            ? breakdown(r, webRows, 'Responses', ['Destinations'], ([routes]) =>
                routeDetails(routes),
              )
            : '')
    }
  </article>`;
}

export function render(r, scan, now = Date.now(), traffic) {
  const { days, q, level, page, pages, events, counts, bars, sums, last, failures } = r;
  const scanFailed =
    scan &&
    (!scan.ok || !scan.updated || !Number.isFinite(scan.time) || now - scan.time > SCAN_MAX_AGE);
  const statsFailed =
    !r.sshStats?.time || now - r.sshStats.time > STATS_MAX_AGE || r.sshStats.missing?.length;
  let status = 'Healthy';
  if (!last || now - last > MONITOR_MAX_AGE) status = 'Stale';
  else if (failures.length || r.denied.length || scanFailed || statsFailed) status = 'Degraded';
  else if (!scan) status = 'Initializing';
  else if (scan.findings.length) status = 'Alert';
  const labels = {
    Healthy: 'Monitor healthy',
    Stale: 'No recent update',
    Degraded: 'Some checks failed',
    Initializing: 'Awaiting first scan',
    Alert: 'Malware signature detected',
  };
  const link = (p) => url(r, { page: p }, 'events');
  const option = (v, label, current) =>
    '<option value="' + v + '"' + (v === current ? ' selected' : '') + '>' + label + '</option>';
  const max = Math.max(1, ...bars.map((b) => b.total));
  const chart = bars
    .map(
      (b) => `<div class="bucket" title="${stamp(b.time)} · ${count(b.total, 'occurrence')}">
    ${levels.map((l) => (b[l] ? `<i class="${l}" style="height:${(100 * b[l]) / max}%"></i>` : '')).join('')}</div>`,
    )
    .join('');
  const scanStatus = !scan
    ? 'No scan report available'
    : !scan.ok
      ? 'Scan incomplete'
      : scan.findings.length
        ? count(scan.findings.length, 'signature match', 'signature matches')
        : 'No signature matches';
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
  <script type="module" src="/dashboard-client.mjs"></script><title>Homelab · Security report</title><link rel="stylesheet" href="/dashboard.css"></head>
  <body><header><div><b><span class="mark">◈</span> Homelab</b><span class="sub">Security monitor</span>
  <strong class="status ${status}">● ${labels[status]}</strong></div></header><div id="notice" role="status"></div>
  <main>
  <div class="heading"><h1>Security overview</h1>
  <nav aria-label="Time range">${[1, 7, 30].map((d) => `<a href="${url(r, { days: d, page: 1, offset: 0 })}" ${d === days ? 'aria-current="true"' : ''}>${d === 1 ? '24h' : d + 'd'}</a>`).join('')}
  <a href="${url(r, {})}" aria-label="Refresh report" title="Refresh">↻</a></nav></div>
  ${failures.length || r.denied.length ? `<p class="warning">Failed checks · ${escape(failures.join(', ') || 'None')} · Incomplete files · ${r.denied.length}</p>` : ''}
  ${r.denied.length ? '<details><summary>Incomplete file checks</summary>' + r.denied.map((p) => '<div>' + escape(p) + '</div>').join('') + '</details>' : ''}
  <article class="activity"><div class="line"><h2>Events</h2><a href="#events">View log ↓</a></div>
  <div class="metrics">${levels.map((l) => `<div class="tile severity"><span class="${l}">● ${l}</span><b>${fmt(sums[l])}</b></div>`).join('')}</div>
  <details><summary>Activity · ${count(counts.total, 'occurrence')}</summary>
  <div class="grid"><div><div class="plot">${chart}</div><div class="axis"><small>${stamp(bars[0].time).slice(5, 16)}</small><small>${days === 1 ? 'Hourly' : 'Daily'} · UTC</small><small>Now</small></div></div>
  <div>${r.top.map((row) => `<div class="rank"><span>${escape(row.kind)}</span><b>${row.n}</b></div>`).join('')}</div></div></details></article>
  ${trafficPanel(r, traffic, now)}
  ${sshPanel(r, now)}
  <article class="scan">
  <div><details><summary><b>ClamAV</b><span>${scanStatus}</span></summary>
  <small>Last scan · ${stamp(scan?.time)} · selected directories<br>Signature update · ${!scan ? 'Unknown' : scan.updated ? 'Within 24 hours of scan' : 'Check updater'}</small></details>
  ${scan && now - scan.time > SCAN_MAX_AGE ? '<span class="warning">Scan overdue</span>' : ''}
  ${scan && !scan.updated ? '<span class="warning">Check updater</span>' : ''}
  </div>
  <div><b>Discord</b><small>${r.queue.depth} queued${r.queue.oldest ? ' · oldest ' + Math.max(0, Math.floor((now - r.queue.oldest) / MINUTE)) + ' min' : ''}</small><span>${r.delivery.discord ? 'Enabled' : 'Off'}</span></div>
  <details><summary><b>Monitor</b><span>${status}</span></summary><small>${stamp(last)} · ${count(r.containers, 'container')} · ${count(r.files, 'file')}</small></details></article>
  <article id="events"><div class="line"><h2>Event log</h2>
  <div class="log-tools"><small>${count(counts.rows, 'record')} · ${count(counts.pending, 'pending Discord alert')}</small>
  <button id="clear-events" aria-label="Clear all events" title="Clear all events" aria-haspopup="dialog">
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <path d="M3 6h18M9 6V3h6v3M5 6l1 15h12l1-15M10 10v7m4-7v7"/>
    </svg>
  </button></div></div>
  <form action="/#events" method="get"><input name="q" type="search" aria-label="Search events" placeholder="Search events" maxlength="120" value="${escape(q)}">
  <select name="level" aria-label="Severity">${option('', 'All severities', level) + levels.map((l) => option(l, l[0].toUpperCase() + l.slice(1), level)).join('')}</select>
  <input type="hidden" name="rank" value="${r.rank}"><input type="hidden" name="days" value="${days}"><button>Filter</button><a href="${url(r, { q: '', level: '', page: 1 }, 'events')}">Reset</a></form>
  <div class="scroll"><table><thead><tr><th>Time · UTC</th><th>Severity</th><th>Event</th><th>Count</th><th>Discord</th></tr></thead>
  <tbody>${events
    .map(
      (
        e,
      ) => `<tr><td>${stamp(e.t).slice(5, 16)}</td><td><span class="${escape(e.level)}">● ${escape(e.level)}</span></td>
  <td><details><summary>${escape(e.kind)}</summary><code>${escape(e.detail)}</code><small>${stamp(e.t)}<br>${escape(advice(e))}</small></details></td><td>${e.n}</td><td>${e.sent ? 'Sent' : 'Pending'}</td></tr>`,
    )
    .join('')}</tbody></table></div>
  ${events.length ? '' : '<p>No events match these filters.</p>'}
  ${pages > 1 ? `<nav>${page > 1 ? `<a href="${link(page - 1)}">← Previous</a>` : ''} Page ${page} of ${pages} ${page < pages ? `<a href="${link(page + 1)}">Next →</a>` : ''}</nav>` : ''}</article>
  </main>
  <dialog id="confirm-clear" aria-labelledby="clear-title" aria-describedby="clear-description">
    <h2 id="clear-title">Clear all events?</h2>
    <p id="clear-description">This permanently removes every event, including events outside your filters. Pending Discord alerts will still send.</p>
    <p role="alert" class="warning"></p>
    <div class="actions"><button id="cancel-clear" autofocus>Cancel</button><button id="confirm-delete">Clear all events</button></div>
  </dialog></body></html>`;
}
