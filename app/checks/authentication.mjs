import { SECOND, MINUTE, RETENTION, MIB } from '../shared/common.mjs';
import { state } from '../shared/state.mjs';
import { readSessions, mergeSessions } from './tailscale.mjs';
import { execFileSync } from 'node:child_process';
import { isIP } from 'node:net';
import { timeUTC } from '../shared/messages.mjs';
import fs from 'node:fs';

export function auth(monitor, msg, when) {
  const login = /^Accepted (\S+) for (\S+) from (\S+)/.exec(msg);
  if (login) {
    const [, method, user, ip] = login;
    if (!isIP(ip)) return;
    const seen = monitor.get(state.ssh.seen, {});
    const known =
      monitor.trust.check(ip, isIP(ip) === 6 ? 'ipv6' : 'ipv4') || seen[ip] > when - RETENTION;
    monitor.event(
      user === 'root' ? 'critical' : known ? 'info' : 'high',
      'SSH login',
      user + ' from ' + ip + ' via ' + method + ' at ' + timeUTC(when),
      false,
    );
    seen[ip] = when;
    monitor.put(
      state.ssh.seen,
      Object.fromEntries(Object.entries(seen).filter(([, t]) => t > monitor.now - RETENTION)),
    );
  }
  const failed = /^Failed .*? from (\S+) port/.exec(msg);
  if (failed && isIP(failed[1])) {
    const ip = failed[1];
    const failures = monitor.get(state.ssh.failures, {});
    for (const key of Object.keys(failures)) {
      failures[key] = failures[key].filter((t) => t > when - 5 * MINUTE);
      if (!failures[key].length) delete failures[key];
    }
    (failures[ip] ??= []).push(when);
    if (failures[ip].length >= 5) {
      monitor.event('warning', 'SSH failures', '5 failed SSH attempts in 5 minutes from ' + ip);
      delete failures[ip];
    }
    monitor.put(state.ssh.failures, failures);
  }
}
export function tailscale(monitor, readRows = readSessions) {
  const previous = monitor.get(state.ssh.tailscale);
  const since = Math.max(monitor.now - RETENTION, (previous?.time ?? 0) - MINUTE);
  const { state: sessions, fresh } = mergeSessions(previous, readRows(since), monitor.now);
  const seen = {};
  for (const s of previous?.sessions ?? []) {
    if (s.ip && s.user) seen[s.ip] = Math.max(seen[s.ip] ?? 0, s.time);
  }
  for (const s of fresh) {
    const known =
      s.ip &&
      (monitor.trust.check(s.ip, isIP(s.ip) === 6 ? 'ipv6' : 'ipv4') ||
        seen[s.ip] > s.time - RETENTION);
    const level = s.user === 'root' ? 'critical' : known ? 'info' : 'high';
    monitor.event(
      level,
      'Tailscale SSH login',
      s.user + ' from ' + (s.ip ?? 'an unknown address') + ' at ' + timeUTC(s.time),
      false,
    );
    if (s.ip) seen[s.ip] = s.time;
  }
  monitor.put(state.ssh.tailscale, sessions);
}
export function journal(monitor) {
  const start = monitor.get(state.journal.time, monitor.get(state.monitor.start));
  const args = [
    '-D',
    '/host/var/log/journal',
    '--no-pager',
    '--quiet',
    '-o',
    'json',
    '--since',
    '@' + Math.floor(start / 1000),
    '_COMM=sshd',
    '+',
    '_COMM=sshd-session',
    '+',
    '_COMM=sshd-auth',
    '+',
    '_COMM=sudo',
    '+',
    '_COMM=systemd-journal',
    '+',
    '_SYSTEMD_UNIT=ssh.service',
  ];
  const output = execFileSync('journalctl', args, {
    encoding: 'utf8',
    timeout: 10 * SECOND,
    maxBuffer: 16 * MIB,
  });
  const seen = new Set(monitor.get(state.journal.cursors, []));
  const recent = [];
  for (const line of output.trim().split('\n').filter(Boolean)) {
    const row = JSON.parse(line);
    const when = Math.floor(Number(row.__REALTIME_TIMESTAMP) / 1000);
    if (when >= monitor.now - MINUTE) recent.push(row.__CURSOR);
    if (seen.has(row.__CURSOR) || when < monitor.get(state.monitor.start)) continue;
    const msg = row.MESSAGE;
    if (typeof msg !== 'string') continue;
    if (row._COMM?.startsWith('sshd')) auth(monitor, msg, when);
    if (row._COMM === 'sudo') {
      const user = /^\s*([\w.-]+)\s*:.*USER=root\s*;\s*COMMAND=/.exec(msg)?.[1];
      if (user && !monitor.config.admins.includes(user))
        monitor.event('high', 'Unexpected sudo', user);
    }
    if (row._COMM === 'systemd-journal' && /corrupt|uncleanly|missed .*messages/i.test(msg))
      monitor.event(
        'high',
        'Journal integrity',
        'Check the systemd journal for missing or damaged entries.',
      );
  }
  monitor.put(state.journal.time, Math.floor((monitor.now - (MINUTE - SECOND)) / 1000) * 1000);
  monitor.put(state.journal.cursors, recent);
  const logs = {};
  for (const name of ['auth.log', 'syslog']) {
    const st = fs.statSync('/host/var/log/' + name, { throwIfNoEntry: false });
    if (st) logs[name] = [st.ino, st.size];
  }
  for (const [name, [inode, size]] of Object.entries(monitor.get(state.journal.logs, {}))) {
    if (!logs[name] || (logs[name][0] === inode && logs[name][1] < size))
      monitor.event('high', 'Log removed or truncated', name);
  }
  monitor.put(state.journal.logs, logs);
}
