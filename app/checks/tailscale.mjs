import { SECOND, HOUR, RETENTION, MIB } from '../shared/common.mjs';
import { execFileSync } from 'node:child_process';
import { isIP } from 'node:net';

export function readSessions(since) {
  try {
    const output = execFileSync(
      'journalctl',
      [
        '-D',
        '/host/var/log/journal',
        '--no-pager',
        '--quiet',
        '-u',
        'tailscaled.service',
        '--since',
        '@' + Math.floor(since / 1000),
        '--output-fields=MESSAGE',
        '-o',
        'json',
        '--grep=^ssh-session.*: (handling new SSH connection from|access granted to)',
      ],
      {
        encoding: 'utf8',
        timeout: 8 * SECOND,
        maxBuffer: 16 * MIB,
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    );
    return output
      .split('\n')
      .filter(Boolean)
      .map((line) => JSON.parse(line));
  } catch (err) {
    // journalctl returns 1 when the filter matches no entries.
    if (err.status === 1 && !err.stderr?.trim() && !err.stdout?.trim()) return [];
    throw err;
  }
}

export function mergeSessions(previous, rows, now) {
  const sessions = new Map();
  for (const s of previous?.sessions ?? []) {
    if (s.time >= now - (s.user ? RETENTION : HOUR)) sessions.set(s.id, { ...s });
  }
  const fresh = [];
  for (const row of rows) {
    if (typeof row.MESSAGE !== 'string') continue;
    const match = /^ssh-session\(([\w-]+)\): (.*)$/.exec(row.MESSAGE);
    if (!match) continue;
    const id = match[1],
      text = match[2];
    const time = Math.floor(Number(row.__REALTIME_TIMESTAMP) / 1000);
    if (!Number.isFinite(time) || time < now - RETENTION) continue;
    const session = sessions.get(id) ?? { id, time };
    const source = /^handling new SSH connection from .* \(([^)]+)\) to ssh-user /.exec(text);
    if (source && isIP(source[1])) {
      session.ip = source[1];
      sessions.set(id, session);
    }
    const grant = /^access granted to .* as ssh-user "([^"]+)"/.exec(text);
    if (grant && !session.user) {
      session.user = grant[1];
      session.time = time;
      sessions.set(id, session);
      if (time >= (previous?.start ?? now)) fresh.push(session);
    }
  }
  return {
    state: { start: previous?.start ?? now, time: now, sessions: [...sessions.values()] },
    fresh,
  };
}
