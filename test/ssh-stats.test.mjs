import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { gzipSync } from 'node:zlib';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { collectSSH, parseLine, summarize } from '../app/checks/ssh-stats.mjs';
import { Monitor } from '../app/monitor.mjs';
import { report, render } from '../app/dashboard/server.mjs';

const now = Date.parse('2026-12-17T16:00:00Z');
const ssh = '2026-12-17T12:00:00.123456+00:00 host sshd-session[12]: ';
const jail = '2026-12-17 12:01:03,120 fail2ban.actions  [111]: NOTICE [sshd] ';
const firewall =
  '2026-12-17T12:00:00+00:00 host kernel: [UFW BLOCK] IN=eth0 OUT= SRC=192.0.2.5 DST=192.0.2.6 PROTO=TCP DPT=22 SYN';
test('counts SSH authentication outcomes, sshd bans and inbound SYN blocks separately', () => {
  const entries = [
    parseLine('auth', ssh + 'Failed password for invalid user demo from 192.0.2.5 port 512 ssh2'),
    parseLine('auth', ssh + 'Accepted publickey for demo from 2001:db8::1 port 121 ssh2'),
    parseLine('fail2ban', jail + 'Found 192.0.2.5 - 2026-12-17'),
    parseLine('fail2ban', jail + 'Ban 192.0.2.5'),
    parseLine('ufw', firewall),
  ];
  assert.deepEqual(summarize(entries, now, 1).totals, {
    attempts: 2,
    accepted: 1,
    failed: 1,
    bans: 1,
    found: 1,
    blocked: 1,
  });
  for (const text of ['Restore Ban', 'Unban', 'already banned'])
    assert.equal(parseLine('fail2ban', jail + text + ' 192.0.2.5'), undefined);
  assert.equal(parseLine('fail2ban', jail.replace('sshd', 'other') + 'Ban 192.0.2.5'), undefined);
  assert.equal(parseLine('auth', ssh + 'Invalid user test from 192.0.2.5 port 22'), undefined);
  for (const text of [
    firewall + ' ACK',
    firewall.replace('22 ', '2222 '),
    firewall.replace('OUT= ', 'OUT=eth1 '),
  ])
    assert.equal(parseLine('ufw', text), undefined);
});

test('reads rotated logs once and ranks IPs independently for each window', (t) => {
  const path = fs.mkdtempSync(join(tmpdir(), 'ssh-stats-'));
  t.after(() => fs.rmSync(path, { recursive: true, force: true }));
  const failed = ssh + 'Failed password for demo from 192.0.2.1 port 444 ssh2\n';
  fs.writeFileSync(join(path, 'auth.log'), failed.repeat(3));
  fs.writeFileSync(join(path, 'auth.log.1.gz'), gzipSync(failed.replace('12-17', '12-09')));
  fs.writeFileSync(join(path, 'fail2ban.log'), (jail + 'Ban 192.0.2.2\n').repeat(2));
  fs.writeFileSync(join(path, 'ufw.log'), firewall);
  const data = collectSSH(now, path);
  assert.deepEqual(data.missing, []);
  assert.equal(data.windows[7].totals.attempts, 3);
  assert.equal(data.windows[30].totals.attempts, 4);
  assert.equal(data.windows[1].sources.find((row) => row.attempts).ip, '192.0.2.1');
  assert.equal(data.windows[1].sources.find((row) => row.bans).bans, 2);
  const m = new Monitor(':memory:', { trustedNetworks: [] });
  t.after(() => m.db.close());
  m.put('sshStats', data);
  const page = () =>
    render(report(m.db, new URLSearchParams('days=1&rank=bans&q=absent'), now), null, now);
  assert.doesNotMatch(page(), /192\.0\.2\.1/);
  assert.match(page(), /192\.0\.2\.2/);
  fs.unlinkSync(join(path, 'fail2ban.log'));
  m.put('sshStats', collectSSH(now, path));
  assert.match(page(), /ranking is unavailable/);
});

test('quiet service logs show source status without counting starts as logins', (t) => {
  const path = fs.mkdtempSync(join(tmpdir(), 'ssh-quiet-'));
  t.after(() => fs.rmSync(path, { recursive: true, force: true }));
  fs.writeFileSync(join(path, 'auth.log'), ssh + 'Server listening on :: port 22.');
  fs.writeFileSync(
    join(path, 'fail2ban.log'),
    "2026-12-17 12:01:03,120 fail2ban.jail [111]: INFO Jail 'sshd' started",
  );
  fs.writeFileSync(join(path, 'ufw.log'), firewall.replace('DPT=22 ', 'DPT=80 '));
  const m = new Monitor(':memory:', { trustedNetworks: [] });
  t.after(() => m.db.close());
  m.put('ports', { 'tcp6 :: port 22': true });
  m.put('fail2banProcess', true);
  m.put('last', now);
  const page = (rank = '') => {
    m.put('sshStats', collectSSH(now, path));
    return render(report(m.db, new URLSearchParams({ rank }), now), null, now);
  };
  const html = page();
  for (const text of [
    '3 of 3 readable',
    'Listening',
    'Running',
    'Started 2026-12-17',
    'OpenSSH attempts</span><b>0</b>',
  ])
    assert.ok(html.includes(text), text);
  fs.appendFileSync(
    join(path, 'auth.log'),
    '\n' + ssh + 'Accepted password for demo from 192.0.2.1 port 22',
  );
  assert.match(page('accepted'), /192\.0\.2\.1/);
  fs.writeFileSync(join(path, 'auth.log'), ssh + 'Failed password for demo from invalid port 22');
  assert.match(page(), /2 of 3 readable/);
  assert.match(page(), /OpenSSH attempts<\/span><b>—/);
});

test('Tailscale correlates grants by session, filters history and sends one event per new grant', (t) => {
  const m = new Monitor(':memory:', { trustedNetworks: [] });
  t.after(() => m.db.close());
  m.now = now;
  const row = (id, text, time = now) => ({
    MESSAGE: 'ssh-session(' + id + '): ' + text,
    __REALTIME_TIMESTAMP: String(time * 1000),
  });
  const source = (id, ip, time) =>
    row(
      id,
      'handling new SSH connection from test@example.org (' + ip + ') to ssh-user "demo"',
      time,
    );
  const grant = (id, user, time) =>
    row(id, 'access granted to test@example.org as ssh-user "' + user + '"', time);
  const history = [
    source('sess-1', '100.64.1.2', now - 2 * 86400000),
    grant('sess-1', 'demo', now - 2 * 86400000),
  ];
  m.tailscale(() => history);
  assert.equal(m.db.prepare('SELECT count(*) n FROM events').get().n, 0);
  const panel = (days, rank = 'tailscale') =>
    render(report(m.db, new URLSearchParams({ days, rank }), m.now), null, m.now);
  m.put('sshStats', {
    time: now,
    missing: [],
    windows: { 1: summarize([], now, 1), 7: summarize([], now, 7) },
  });
  assert.doesNotMatch(panel(1), /100\.64\.1\.2/);
  assert.match(panel(7), /100\.64\.1\.2/);
  m.now += 1000;
  const starts = [
    source('sess-2', '100.64.1.2'),
    source('sess-3', 'fd00::1'),
    source('sess-4', '100.64.1.3'),
  ];
  m.tailscale(() => starts);
  const rows = [
    grant('sess-3', 'demo'),
    grant('sess-2', 'demo'),
    grant('sess-4', 'root'),
    row('sess-5', 'access denied to test@example.org'),
  ];
  m.tailscale(() => rows);
  m.tailscale(() => [...starts, ...rows]);
  const alerts = m.db.prepare('SELECT * FROM events ORDER BY id').all();
  assert.deepEqual(
    alerts.map((e) => e.level),
    ['high', 'info', 'critical'],
  );
  assert.ok(alerts.every((e) => e.kind === 'Tailscale SSH login' && e.sent === 0));
  assert.match(alerts[0].detail, /fd00::1/);
  assert.doesNotMatch(JSON.stringify([m.get('tailscale'), alerts]), /example.org/);
  assert.match(panel(7), /Tailscale SSH<\/span><b>4/);
  assert.doesNotMatch(panel(7, '').split('<article id="events"')[0], /100\.64\.1\.2/);
});
