import test from 'node:test';
import assert from 'node:assert/strict';
import { countryLookup, firewall, scope, summarize, web } from '../app/services/traffic.mjs';
import { Monitor } from '../app/monitor.mjs';
import { report, render } from '../app/dashboard/server.mjs';

const now = Date.parse('2026-12-17T16:00:00Z');
const sample =
  '2026-12-17T14:00:00+00:00 host kernel: [UFW BLOCK] IN=eth0 OUT= SRC=10.0.0.1 DST=10.0.0.2 PROTO=UDP DPT=123';
const date = '[17/Dec/2026:14:00:00 +0000]';
test('classifies private, public, and special addresses and locates IPv4 and IPv6 locally', () => {
  assert.equal(scope('192.168.10.15'), 'private');
  assert.equal(scope('fd00::1'), 'private');
  assert.equal(scope('fe80::1'), 'other');
  assert.equal(scope('8.8.8.8'), 'public');
  const lookup = countryLookup(Buffer.from('8.8.8.0,8.8.8.255,US\n2001:db8::,2001:db8::ffff,GB\n'));
  assert.equal(lookup('8.8.8.8'), 'United States');
  assert.equal(lookup('2001:db8::1'), 'United Kingdom');
  assert.equal(lookup('9.9.9.9'), 'Unknown');
});
test('uses the client status and removes query parameters', () => {
  const request = ' - GET https example "/private?token=secret" [Client 192.0.2.5]';
  for (const line of [
    date + ' - 200 403' + request,
    date + ' 403' + request,
    '192.0.2.5 - - ' + date + ' "GET /private HTTP/1.1" 403 12 "-" "-"',
  ]) {
    assert.deepEqual(web(line), {
      time: now - 7200000,
      ip: '192.0.2.5',
      status: '403',
      method: 'GET',
      scheme: line.startsWith('[') ? 'https' : null,
      host: line.startsWith('[') ? 'example' : null,
      path: '/private',
      upstream: null,
    });
  }
  assert.equal(web(date + ' - 403 200' + request), undefined);
});
test('routes stay with the matching client, status and time window', (t) => {
  const line =
    date +
    ' - 404 404 - GET https site.example "/api/items?key=secret" [Client 192.0.2.5] [Length 0] [Gzip -] [Sent-to 10.0.0.7] "referrer" "agent"';
  const events = [
    line,
    line,
    line.replace('key=secret', 'other=private'),
    line.replace('/api/items', '/reset/sensitive'),
    line.replace('192.0.2.5', '192.0.2.6').replace('site.example', '192.0.2.9'),
    line.replace('404 404', '404 401').replace('items', 'other-status'),
    line.replace('17/Dec', '11/Dec').replace('items', 'old'),
  ].map(web);
  const w = summarize(events, 1, now, () => '-');
  const [[ip, n, routes], [other, , targets]] = w.byStatus[404];
  assert.equal(ip, '192.0.2.5');
  assert.equal(n, 4);
  assert.equal(routes.length, 2);
  assert.equal(routes[0].n, 3);
  assert.equal(routes[0].upstream, '10.0.0.7');
  assert.doesNotMatch(JSON.stringify(w), /secret|other=private/);
  assert.equal(routes[1].path, '/reset/sensitive');
  assert.equal(other, '192.0.2.6');
  assert.equal(targets[0].host, '192.0.2.9');
  assert.doesNotMatch(JSON.stringify(w), /referrer|agent|\/old/);
  const m = new Monitor(':memory:', { trustedNetworks: [] });
  t.after(() => m.db.close());
  const page = (rank) =>
    render(report(m.db, new URLSearchParams({ days: 1, rank }), now), null, now, {
      time: now,
      windows: { 1: w },
      errors: [],
      skipped: 0,
    });
  assert.doesNotMatch(page(''), /site\.example/);
  const html = page('404');
  assert.match(html, /2 routes/);
  assert.ok(html.includes('GET https://site.example/api/items'));
  assert.ok(html.includes('https://192.0.2.9/api/items'));
  assert.ok(html.includes('/reset/sensitive'));
  assert.match(html, /Upstream · 10\.0\.0\.7/);
  assert.doesNotMatch(html, /other-status/);
  routes[0].path = '/path?x=1&y=<script>';
  assert.match(page('404'), /x=1&amp;y=/);
  assert.match(page('404'), /&lt;script&gt;/);
});
test('time windows and chart totals include all UFW protocols without counting HTTP errors', () => {
  const block = firewall(sample);
  const events = [
    block,
    block,
    { ...block, ip: '8.8.8.8', time: now - 86400001 },
    { time: now, ip: '127.0.0.1', status: '404' },
  ];
  assert.equal(summarize(events, 1, now, () => '-').total, 2);
  const s = summarize(events, 7, now, () => 'United States');
  assert.equal(
    s.bars.reduce((a, b) => a + b),
    3,
  );
  assert.equal(s.http[404], 1);
  assert.deepEqual(s.ports, [['UDP / 123', 3]]);
  assert.deepEqual(s.countries, [['United States', 1]]);
  assert.equal(s.sources[0][1], 2);
});
test('traffic report escapes labels in the source rankings', (t) => {
  const m = new Monitor(':memory:', { trustedNetworks: [] });
  t.after(() => m.db.close());
  const data = {
    time: now,
    errors: [],
    skipped: 0,
    windows: { 7: summarize([firewall(sample)], 7, now, () => '-') },
  };
  data.windows[7].countries.push(['<script>', 1]);
  const html = render(report(m.db, new URLSearchParams(), now), null, now, data);
  assert.match(html, /UDP \/ 123/);
  assert.match(html, /&lt;script&gt;/);
  assert.doesNotMatch(html, /<script>/);
});

test('only the selected metric reveals its IPs, with pagination and time filters', (t) => {
  const m = new Monitor(':memory:', { trustedNetworks: [] });
  t.after(() => m.db.close());
  const events = Array.from({ length: 27 }, (_, i) => ({
    time: now,
    ip: '10.0.0.' + (i + 1),
    port: 'UDP / 123',
  }));
  events.push(
    { time: now, ip: '8.8.8.8', port: 'TCP / 22' },
    { time: now, ip: '192.0.2.5', status: '401' },
    { time: now, ip: '192.0.2.6', status: '404' },
  );
  const data = {
    time: now,
    errors: [],
    skipped: 0,
    windows: { 1: summarize(events, 1, now, () => 'United States') },
  };
  const page = (rank = '', offset = 0) =>
    render(
      report(m.db, new URLSearchParams({ rank, offset, days: 1, q: 'x&y' }), now),
      null,
      now,
      data,
    );
  assert.doesNotMatch(page(), /10\.0\.0\.|8\.8\.8\.8|192\.0\.2\./);
  assert.match(page(), /days=1&amp;q=x%26y.*rank=401/);
  assert.match(page('401'), /192\.0\.2\.5/);
  assert.doesNotMatch(page('401'), /192\.0\.2\.6/);
  assert.match(page('403'), /No matching IPs/);
  assert.doesNotMatch(page('public'), /10\.0\.0\./);
  assert.match(page('public'), /8\.8\.8\.8/);
  assert.match(page('private'), /27 sources/);
  assert.match(page('private'), /offset=1/);
  assert.equal(page('private', 1).match(/<td>10\.0\.0\./g).length, 2);
});
