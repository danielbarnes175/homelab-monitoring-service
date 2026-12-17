import test from 'node:test';
import assert from 'node:assert/strict';
import { Monitor, eventControl } from '../app/monitor.mjs';
import { report, render, handler, clearRequest } from '../app/dashboard/server.mjs';
import { createServer } from 'node:http';

test('report filters, grouped occurrences, pagination and safe HTML', (t) => {
  const { db } = new Monitor(':memory:', { trustedNetworks: [] });
  t.after(() => db.close());
  const now = Date.now();
  const insert = db.prepare('INSERT INTO events(t,level,kind,detail,n) VALUES(?,?,?,?,?)');
  for (let n = 0; n < 41; n++)
    insert.run(now - n, 'info', 'SSH login', '<script>bad()</script>', 2);
  insert.run(now - 86400001, 'critical', 'Miner', 'test', 1);
  const read = (q) => report(db, new URLSearchParams(q), now);
  assert.equal(read('').counts.total, 83);
  const data = read('days=1&level=info&q=ssh&page=2');
  assert.equal(data.events.length, 1);
  assert.equal(data.bars.at(-1).total, 82);
  assert.equal(data.sums.critical, 0);
  assert.equal(read("q=' OR 1=1").counts.total, 0);
  const html = render(data, null);
  assert.match(html, /id="clear-events"/);
  assert.doesNotMatch(html, /<footer|<a class="(rank|tile severity)"|#network|#ssh/);
  assert.ok(html.includes('&lt;script&gt;'));
  assert.ok(!html.includes('<script>'));
  assert.ok(render(read('q=absent'), null).includes('No events match'));
});

test('serves dashboard assets on arbitrary host ports', async (t) => {
  const server = createServer(handler);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const res = await fetch('http://127.0.0.1:' + server.address().port + '/dashboard.css');
  assert.equal(res.status, 200);
});

test('report identifies the scan scope and separates occurrences from records', (t) => {
  const m = new Monitor(':memory:', { trustedNetworks: [] });
  t.after(() => m.db.close());
  m.event('critical', 'Miner process name', 'example');
  m.event('critical', 'Miner process name', 'example');
  const html = render(report(m.db, new URLSearchParams()), {
    ok: true,
    updated: true,
    time: Date.now(),
    findings: [],
  });
  for (const text of [
    '2 occurrences',
    '1 record · 1 pending Discord alert',
    'No signature matches',
    'Check the executable',
    'selected directories',
  ])
    assert.ok(html.includes(text), text);
});

import { once } from 'node:events';
import { mkdtempSync, rmdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

test('clear all requires same-origin confirmation and preserves queued alerts', async (t) => {
  const m = new Monitor(':memory:', { trustedNetworks: [] });
  const dir = mkdtempSync(join(tmpdir(), 'events-'));
  const path = join(dir, 'events.sock');
  const control = eventControl(m, path);
  const server = createServer((req, res) => clearRequest(req, res, path));
  t.after(() => {
    server.close();
    control.close();
    m.db.close();
    rmdirSync(dir);
  });
  await once(control, 'listening');
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const origin = 'http://127.0.0.1:' + server.address().port;
  const post = (headers) => fetch(origin + '/events/clear', { method: 'POST', headers });
  const headers = { origin, 'x-clear-events': 'confirm' };
  m.db.exec(
    "INSERT INTO events(t,level,kind,detail,n,sent) VALUES(1,'info','old','sent',1,1),(2,'critical','new','queued',2,0)",
  );
  assert.equal((await post({ origin })).status, 403);
  assert.equal((await post({ ...headers, origin: 'http://other.test' })).status, 403);
  m.delivering = true;
  assert.equal((await post(headers)).status, 409);
  assert.equal(
    (
      await post({
        ...headers,
        origin: origin.replace('http:', 'https:'),
        'x-forwarded-proto': 'https',
      })
    ).status,
    409,
  );
  m.delivering = false;
  assert.deepEqual(await (await post(headers)).json(), { deleted: 2 });
  assert.deepEqual(await (await post(headers)).json(), { deleted: 0 });
  assert.equal(m.db.prepare('SELECT count(*) n FROM events').get().n, 0);
  assert.deepEqual(
    m.db
      .prepare('SELECT detail FROM pending')
      .all()
      .map((e) => e.detail),
    ['queued'],
  );
});
