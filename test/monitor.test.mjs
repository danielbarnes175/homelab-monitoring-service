import { notification } from '../app/shared/messages.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import { Monitor, decodeIP } from '../app/monitor.mjs';
import config from '../config.example.json' with { type: 'json' };

function setup(t, extra = {}) {
  const m = new Monitor(':memory:', { ...config, ...extra });
  t.after(() => m.db.close());
  m.events = () => m.db.prepare('SELECT * FROM events ORDER BY id').all();
  return m;
}

test('first, repeat, root, trusted and IPv6 logins', (t) => {
  const m = setup(t, { trustedNetworks: ['192.0.2.0/24'] });
  for (const [user, ip] of [
    ['test', '::1'],
    ['test', '::1'],
    ['root', '::1'],
    ['user', '192.0.2.1'],
  ])
    m.auth('Accepted publickey for ' + user + ' from ' + ip + ' port 123 ssh2', m.now);
  assert.deepEqual(
    m.events().map((e) => e.level),
    ['high', 'info', 'critical', 'info'],
  );
});

test('failure bursts expire and repeated alerts coalesce', (t) => {
  const m = setup(t);
  for (let i = 0; i < 10; i++) m.auth('Failed password for user from 192.0.2.1 port 1', m.now);
  assert.equal(m.events()[0].n, 2);
  m.auth('Failed password for user from 192.0.2.2 port 2', m.now);
  m.auth('Failed password for user from 192.0.2.2 port 2', m.now + 310000);
  assert.equal(m.get('ssh.failures')['192.0.2.2'].length, 1);
});

test('initial baseline silent, changed keys, added cron and removed account detected', (t) => {
  const m = setup(t);
  m.snapshot('files', { authorized_keys: 'a' }, 'File');
  m.snapshot('accounts', { test: 1 }, 'Account');
  assert.equal(m.events().length, 0);
  m.snapshot('files', { authorized_keys: 'b', cron: 'c' }, 'File');
  m.snapshot('accounts', {}, 'Account');
  assert.deepEqual(
    m.events().map((e) => e.detail),
    ['changed authorized_keys', 'added cron', 'removed test'],
  );
});

test('Docker inventory flags privileged access, sockets and published ports', (t) => {
  const m = setup(t);
  m.docker({ time: m.now, containers: [] });
  m.docker({
    time: m.now,
    containers: [
      {
        name: 'demo',
        image: 'example',
        privileged: true,
        mounts: [['/run/docker.sock', '/sock', true]],
        ports: [['0.0.0.0', 8080, 'tcp', 80]],
      },
    ],
  });
  assert.equal(m.events().length, 2);
  assert.match(m.events()[1].detail, /privileged.*docker.sock.*8080/);
  m.docker({ time: m.now, containers: [] });
  assert.equal(m.get('containers').demo, 'example');
  assert.throws(() => m.docker({ time: 0, containers: [] }));
});

test('Linux network address decoding', () => {
  assert.equal(decodeIP('0100007F'), '127.0.0.1');
  assert.equal(decodeIP('00000000000000000000000001000000'), '::1');
});

test('Discord rejects unknown endpoints and keeps undelivered alerts', async (t) => {
  const m = setup(t);
  m.event('high', 'Test', 'fake');
  await assert.rejects(m.deliver('https://example.com/'));
  assert.equal(m.events()[0].sent, 0);
});

test('Discord alerts distinguish evidence from a diagnosis', () => {
  const event = {
    level: 'high',
    kind: 'SSH login',
    detail: 'test from 192.0.2.1',
    n: 1,
    t: Date.UTC(2026, 0, 1),
  };
  const alert = notification(event, 'demo');
  assert.match(alert, /recent login/);
  assert.match(alert, /1 occurrence$/);
  assert.match(
    notification({ ...event, kind: 'Miner process name', n: 2 }, 'demo'),
    /Check the executable/,
  );
  const summary = notification(
    { ...event, kind: 'Daily summary', level: 'info', detail: '2 high' },
    'demo',
  );
  assert.match(summary, /2025-12-31 UTC/);
  assert.doesNotMatch(summary, /occurrence/);
});

test('SSH attempts survive health updates and a failing check across five ticks', async (t) => {
  const m = setup(t);
  m.put('sshStats', { time: m.now });
  const checks = {
    journal(monitor) {
      monitor.auth('Failed password for demo from 192.0.2.3 port 22', monitor.now);
    },
    docker() {
      throw Error('simulated failure');
    },
  };
  for (let i = 0; i < 5; i++) {
    if (i === 3) delete checks.docker;
    await m.tick({ checks, readSecret: () => '' });
    assert.deepEqual(m.get('failures'), i < 3 ? ['docker'] : []);
  }
  assert.equal(m.events().filter((e) => e.kind === 'SSH failures').length, 1);
  assert.deepEqual(m.get('ssh.failures'), {});
});
