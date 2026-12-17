import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { Monitor } from '../app/monitor.mjs';
import { scanner } from '../app/checks/scanner.mjs';
import { report, render, trafficReport } from '../app/dashboard/server.mjs';
import { deliveryStep } from '../app/notifications.mjs';
import { queueStats, state } from '../app/shared/state.mjs';
import { inspectSSH, sshPathsFor } from '../app/shared/fingerprints.mjs';
import { files } from '../app/checks/files.mjs';
import { collect } from '../app/services/traffic.mjs';
import { MINUTE, SCAN_MAX_AGE } from '../app/shared/common.mjs';

const sshPaths = sshPathsFor('example');
function setup(t) {
  const root = fs.mkdtempSync(join(tmpdir(), 'homelab-test-'));
  const m = new Monitor(':memory:', { trustedNetworks: [], watch: sshPaths, sshPaths });
  t.after(() => {
    m.db.close();
    fs.rmSync(root, { recursive: true, force: true });
  });
  const page = (scan, now = m.now) => render(report(m.db, new URLSearchParams(), now), scan, now);
  const tick = (checks = {}, collectStats = (time) => ({ time, missing: [] })) =>
    m.tick({ checks, collectStats, readSecret: () => '' });
  return { root, m, tick, page };
}

test('Docker upgrades legacy baselines quietly and detects same-tag image replacement', (t) => {
  const { m } = setup(t);
  const inspect = (image, imageId) =>
    m.docker({ time: m.now, containers: [{ name: 'web', image, imageId, ports: [], mounts: [] }] });
  inspect('nginx');
  inspect('nginx:latest', 'a');
  inspect('nginx:stable', 'a');
  inspect('nginx:stable', 'b');
  assert.equal(m.db.prepare('SELECT count(*) n FROM events').get().n, 1);
});

test('scan failures persist across ticks, commit alerts and recover independently of matches', async (t) => {
  const { root, m, tick, page } = setup(t);
  const path = join(root, 'scan');
  const checks = { scanner: (monitor) => scanner(monitor, path) };
  await tick(checks);
  assert.match(page(null), /Awaiting first scan/);
  const scan = { time: m.now, updated: true, findings: ['sample'], ok: false };
  for (const patch of [
    {},
    {},
    { ok: true, updated: false, time: m.now + 1 },
    { updated: true, time: m.now - SCAN_MAX_AGE - 1 },
  ]) {
    Object.assign(scan, patch);
    fs.writeFileSync(path, JSON.stringify(scan));
    assert.equal(await tick(checks), false);
    assert.match(page(scan), /Some checks failed/);
    assert.deepEqual(m.get('failures'), ['scanner']);
  }
  assert.equal(
    m.db.prepare("SELECT count(*) n FROM events WHERE kind='Malware scan failed'").get().n,
    1,
  );
  scan.time = Date.now() + 2;
  fs.writeFileSync(path, JSON.stringify(scan));
  assert.equal(await tick(checks), true);
  assert.match(page(scan), /Malware signature detected/);
});

test('failed SSH collection retains the last report, degrades health and recovers', async (t) => {
  const { m, page, tick } = setup(t);
  const previous = { time: m.now - 4 * MINUTE, windows: { 7: { totals: {} } } };
  m.put('sshStats', previous);
  assert.equal(
    await tick({}, () => {
      throw Error('simulated');
    }),
    false,
  );
  assert.deepEqual(m.get('sshStats'), previous);
  assert.match(page(null), /SSH log check overdue/);
  assert.match(page(null), /Statistics age · 4 min/);
  assert.equal(await tick(), true);
});

test('Discord respects retry deadlines, priorities and cleared alerts without blocking checks', async (t) => {
  const { m, tick } = setup(t);
  const url = 'https://discord.com/api/webhooks/123/fake';
  const sent = [];
  let status = 429;
  const options = {
    hostname: () => 'demo',
    send: async (_, req) => {
      sent.push(JSON.parse(req.body).content);
      return {
        ok: status === 204,
        status,
        headers: { get: () => null },
        json: async () => ({ retry_after: 7 }),
      };
    },
  };
  m.event('info', 'First', 'first');
  m.clearEvents();
  m.event('critical', 'Second', 'second');
  const before = Date.now();
  await deliveryStep(m, url, options);
  assert.ok(m.get(state.monitor.retry).until >= before + 7000);
  await deliveryStep(m, url, options);
  assert.equal(sent.length, 1);
  assert.match(sent[0], /second/);
  assert.equal(queueStats(m.db).depth, 2);
  m.put(state.monitor.retry, { backoff: 2000 });
  status = 503;
  await deliveryStep(m, url, options);
  assert.equal(m.get(state.monitor.retry).backoff, 4000);
  m.put(state.monitor.retry, {});
  status = 204;
  let finish;
  const pending = deliveryStep(m, url, {
    ...options,
    send: () =>
      new Promise((resolve) => {
        finish = resolve;
      }),
  });
  assert.equal(m.delivering, true);
  assert.equal(await tick(), true);
  finish({ ok: true });
  await pending;
  assert.equal(queueStats(m.db).depth, 1);
  await deliveryStep(m, url, options);
  assert.match(sent.at(-1), /first/);
  assert.equal(queueStats(m.db).depth, 0);
});

test('SSH fingerprints follow renamed replacements and flag stale, missing and symlink targets', (t) => {
  const { m, root } = setup(t);
  for (const path of [...sshPaths, '/etc/passwd', '/etc/group']) {
    fs.mkdirSync(dirname(root + path), { recursive: true });
    fs.writeFileSync(root + path, 'fixture');
  }
  const check = () => files(m, root, () => inspectSSH(sshPaths, root));
  check();
  const key = root + sshPaths[1];
  fs.writeFileSync(key + '.new', 'changed');
  fs.renameSync(key + '.new', key);
  check();
  assert.equal(
    m.db.prepare("SELECT detail FROM events WHERE kind='Protected file'").get().detail,
    'changed ' + sshPaths[1],
  );
  fs.unlinkSync(key);
  check();
  assert.deepEqual(m.get('denied'), [sshPaths[1]]);
  fs.symlinkSync(root + '/etc/passwd', key);
  check();
  assert.deepEqual(m.get('denied'), [sshPaths[1]]);
  files(m, root, () => ({ ...inspectSSH(sshPaths, root), time: 0 }));
  assert.equal(m.get('denied').length, 3);
});

test('traffic caps routes without losing totals and refreshes cached reports on replacement', (t) => {
  const { root } = setup(t);
  fs.writeFileSync(join(root, 'ufw.log'), '');
  fs.writeFileSync(
    join(root, 'proxy_access.log'),
    Array.from(
      { length: 75 },
      (_, i) =>
        '192.0.2.1 - - [17/Dec/2026:14:00:00 +0000] "GET /' +
        i +
        '?token=secret HTTP/1.1" 404 12 "-" "-"',
    ).join('\n'),
  );
  const data = collect(Date.parse('2026-12-17T16:00:00Z'), () => '-', root, root);
  assert.equal(data.windows[1].http[404], 75);
  assert.equal(data.windows[1].omitted, 25);
  assert.doesNotMatch(JSON.stringify(data), /secret/);
  const path = join(root, 'current');
  fs.writeFileSync(path, JSON.stringify(data));
  const old = trafficReport(path);
  assert.equal(old, trafficReport(path));
  fs.writeFileSync(path + '.new', '{}');
  fs.renameSync(path + '.new', path);
  assert.deepEqual(trafficReport(path), {});
});

test('a rejected Discord payload does not block subsequent alerts', async (t) => {
  const { m } = setup(t);
  m.event('critical', 'First', 'invalid');
  m.event('info', 'Second', 'valid');
  const sent = [];
  const options = {
    hostname: () => 'demo',
    send: async (_, req) => {
      sent.push(JSON.parse(req.body).content);
      return sent.length === 1 ? { ok: false, status: 400 } : { ok: true };
    },
  };
  for (let i = 0; i < 2; i++)
    await deliveryStep(m, 'https://discord.com/api/webhooks/123/fake', options);
  assert.match(sent[1], /valid/);
  assert.equal(queueStats(m.db).depth, 1);
  assert.equal(m.get(state.monitor.retry).deferred, true);
});
