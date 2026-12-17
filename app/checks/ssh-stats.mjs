import { DAY, logError } from '../shared/common.mjs';
import fs from 'node:fs';
import { readLog, rotatedLogs } from '../shared/logs.mjs';
import { isIP } from 'node:net';
import { join } from 'node:path';

const sources = ['auth', 'fail2ban', 'ufw'];

export function parseLine(source, line) {
  let time, ip, field;
  if (source === 'auth') {
    const m =
      /^(\S+) \S+ sshd(?:-session|-auth)?\[\d+\]: (Accepted|Failed) \S+ for (?:invalid user )?.* from (\S+) port \d+\b/.exec(
        line,
      );
    if (!m) return;
    time = Date.parse(m[1]);
    field = m[2] === 'Accepted' ? 'accepted' : 'failed';
    ip = m[3];
  } else if (source === 'fail2ban') {
    // The host writes Fail2ban timestamps in UTC. A restored ban is not a new ban.
    const m =
      /^(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d),(\d{3})\s+fail2ban\.\w+\s+\[\d+\]:\s+\w+\s+\[sshd\] (Found|Ban) (\S+)/.exec(
        line,
      );
    if (!m) return;
    time = Date.parse(m[1] + 'T' + m[2] + '.' + m[3] + 'Z');
    field = m[4] === 'Ban' ? 'bans' : 'found';
    ip = m[5];
  } else if (source === 'ufw') {
    // Count inbound TCP SYN packets for the host SSH port. Retries can repeat.
    if (
      !/\[UFW BLOCK\] IN=\S+ OUT= /.test(line) ||
      !/ PROTO=TCP /.test(line) ||
      !/ DPT=22 /.test(line) ||
      !/\bSYN\b/.test(line) ||
      /\bACK\b/.test(line)
    )
      return;
    time = Date.parse(line.split(' ', 1)[0]);
    field = 'blocked';
    ip = / SRC=(\S+)/.exec(line)?.[1];
  }
  if (Number.isFinite(time) && isIP(ip)) return { time, ip, field };
}

function empty() {
  return { attempts: 0, accepted: 0, failed: 0, found: 0, bans: 0, blocked: 0 };
}

export function summarize(entries, now, days) {
  const ips = new Map(),
    totals = empty();
  for (const { time, ip, field } of entries) {
    if (time < now - days * DAY || time > now) continue;
    if (!ips.has(ip)) ips.set(ip, { ip, ...empty() });
    for (const row of [totals, ips.get(ip)]) {
      row[field]++;
      if (field === 'accepted' || field === 'failed') row.attempts++;
    }
  }
  return { totals, sources: [...ips.values()] };
}
function parseLog(lines, source, latest) {
  const entries = [];
  for (const line of lines) {
    if (source === 'auth' && / sshd(?:-session|-auth)?\[\d+\]: /.test(line)) {
      const time = Date.parse(line.split(' ', 1)[0]);
      if (time > latest.auth) latest.auth = time;
    }
    if (source === 'fail2ban') {
      const jail =
        /^(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d),(\d{3}).* Jail 'sshd' (started|stopped)\s*$/.exec(
          line,
        );
      if (jail) {
        const time = Date.parse(jail[1] + 'T' + jail[2] + '.' + jail[3] + 'Z');
        if (time > latest.jail) {
          latest.jail = time;
          latest.started = jail[4] === 'started';
        }
      }
    }
    const entry = parseLine(source, line);
    if (entry) entries.push(entry);
    else if (
      (source === 'auth' && / sshd(?:-session|-auth)?\[\d+\]: (Accepted|Failed) /.test(line)) ||
      (source === 'fail2ban' && /\[sshd\] (Found|Ban) /.test(line))
    ) {
      throw Error('Unrecognized authentication or ban record.');
    }
  }
  return entries;
}

export function collectSSH(now, dir = '/host/var/log') {
  const entries = [],
    missing = [];
  const latest = { auth: 0, jail: 0 };
  const files = fs.readdirSync(dir);
  for (const source of sources) {
    const base = source + '.log';
    const matches = rotatedLogs(files, (name) => name === base);
    try {
      if (!matches.includes(base)) throw Error('The current log is missing.');
      for (const file of matches) {
        for (const entry of readLog(join(dir, file), (lines) => parseLog(lines, source, latest)))
          entries.push(entry);
      }
    } catch (err) {
      logError('SSH log ' + source, err);
      missing.push(source);
    }
  }
  const windows = {};
  for (const days of [1, 7, 30]) windows[days] = summarize(entries, now, days);
  return { time: now, missing, latest, windows };
}
