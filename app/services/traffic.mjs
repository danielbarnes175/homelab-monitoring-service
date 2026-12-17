import { MINUTE, DAY, RETENTION, logError } from '../shared/common.mjs';
import { readLog, rotatedLogs } from '../shared/logs.mjs';
import fs from 'node:fs';
import { isIP, BlockList } from 'node:net';
import { gunzipSync } from 'node:zlib';
import { setTimeout as sleep } from 'node:timers/promises';

const local = new BlockList();
for (const [ip, bits] of [
  ['10.0.0.0', 8],
  ['172.16.0.0', 12],
  ['192.168.0.0', 16],
  ['fc00::', 7],
])
  local.addSubnet(ip, bits, isIP(ip) === 4 ? 'ipv4' : 'ipv6');
const special = new BlockList();
for (const [ip, bits] of [
  ['0.0.0.0', 8],
  ['127.0.0.0', 8],
  ['100.64.0.0', 10],
  ['169.254.0.0', 16],
  ['192.0.2.0', 24],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 3],
  ['::', 127],
  ['fe80::', 10],
  ['ff00::', 8],
  ['2001:db8::', 32],
])
  special.addSubnet(ip, bits, isIP(ip) === 4 ? 'ipv4' : 'ipv6');

export function scope(ip) {
  const type = isIP(ip) === 6 ? 'ipv6' : 'ipv4';
  if (local.check(ip, type)) return 'private';
  return special.check(ip, type) ? 'other' : 'public';
}

function numeric(ip) {
  if (ip.includes('.')) return ip.split('.').reduce((n, s) => n * 256n + BigInt(s), 0n);
  const [a, b] = ip.split('::');
  const left = a ? a.split(':') : [],
    right = b ? b.split(':') : [];
  const parts = [...left, ...Array(8 - left.length - right.length).fill('0'), ...right];
  return parts.reduce((n, s) => n * 65536n + BigInt('0x' + s), 0n);
}

// Search the local DB-IP Lite CSV. Keep byte offsets instead of one object per range.
export function countryLookup(buffer) {
  const offsets = new Uint32Array(1 + buffer.length / 12);
  let n = 0;
  for (let i = 0; i < buffer.length;) {
    offsets[n++] = i;
    const end = buffer.indexOf(10, i);
    if (end < 0) break;
    i = end + 1;
  }
  const names = new Intl.DisplayNames(['en'], { type: 'region' });
  return (ip) => {
    if (!isIP(ip) || ip.includes('%') || (ip.includes(':') && ip.includes('.'))) return 'Unknown';
    const version = isIP(ip),
      target = numeric(ip);
    let lo = 0,
      hi = n - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      const [start, end, code] = buffer
        .toString('ascii', offsets[mid], mid + 1 < n ? offsets[mid + 1] : buffer.length)
        .trim()
        .split(',');
      if (isIP(start) > version || (isIP(start) === version && numeric(start) > target))
        hi = mid - 1;
      else if (isIP(start) < version || numeric(end) < target) lo = mid + 1;
      else return code === 'ZZ' ? 'Unknown' : names.of(code);
    }
    return 'Unknown';
  };
}

// Detach retained fields from potentially long log strings.
function copy(value) {
  return value == null ? null : Buffer.from(value).toString();
}
export function firewall(line) {
  if (!line.includes('[UFW BLOCK]')) return;
  const time = Date.parse(line.split(' ', 1)[0]);
  const ip = / SRC=(\S+)/.exec(line)?.[1];
  const proto = / PROTO=([A-Z0-9]+)/.exec(line)?.[1];
  const port = / DPT=(\d+)\b/.exec(line)?.[1];
  if (!isIP(ip) || !Number.isFinite(time)) throw Error('Unknown firewall format');
  return {
    time,
    ip: copy(ip),
    port:
      port && proto && proto.length <= 12 && port.length <= 5 ? copy(proto + ' / ' + port) : null,
  };
}

function hostLabel(value) {
  if (!value || value === '-' || value.length > 255) return null;
  return isIP(value) || /^(?:[a-z0-9_.-]+|\[[a-f0-9:]+\])(?::\d{1,5})?$/i.test(value)
    ? value
    : null;
}

export function web(line) {
  if (!line.trim()) return;
  // NPM writes the upstream status first and the client response second.
  const proxy =
    /^\[([^\]]+)\] (?:(?:-|[A-Z]+) (?:[\d, :]+|-) )?(\d{3}) - [^"]*"[^"]*" \[Client ([^\]]+)\]/.exec(
      line,
    );
  const combined = /^(\S+) .*?\[([^\]]+)\] "[^"]*" (\d{3}) /.exec(line);
  const [, date, status, ip] =
    proxy ?? (combined ? [null, combined[2], combined[3], combined[1]] : []);
  if (!status) throw Error('Unknown proxy format');
  if (!['401', '403', '404'].includes(status)) return;
  const time = Date.parse(date.replace(/^(\d+)\/(\w+)\/(\d+):/, '$1 $2 $3 '));
  if (!Number.isFinite(time)) throw Error('Invalid date');
  const request = proxy
    ? / - (?<method>[A-Z]{1,16}) (?<scheme>\S+) (?<host>\S+) "(?<uri>[^"]*)" \[Client /.exec(
        proxy[0],
      )?.groups
    : /\] "(?<method>[A-Z]{1,16}) (?<uri>\S+) HTTP\/[\d.]+"/.exec(combined[0])?.groups;
  const upstream =
    proxy &&
    /^ \[Length [^\]]+\] \[Gzip [^\]]+\] \[Sent-to ([^\]]+)\]/.exec(line.slice(proxy[0].length));
  return {
    time,
    ip: isIP(ip) ? copy(ip) : 'Unknown',
    status,
    method: copy(request?.method),
    scheme: copy(request?.scheme?.slice(0, 16)),
    host: copy(hostLabel(request?.host)),
    path: copy(request?.uri?.split(/[?#]/, 1)[0].slice(0, 512)),
    upstream: copy(hostLabel(upstream?.[1])),
  };
}

function add(map, key) {
  map.set(key, (map.get(key) ?? 0) + 1);
}
const sorted = (map) => [...map].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
function top(map) {
  return sorted(map).slice(0, 10);
}

const MAX_ROUTES = 3000,
  MAX_PER_CLIENT = 50,
  MAX_ADDRESSES = 10000;
function windowStats(days, now, lookup) {
  let retained = 0,
    omitted = 0,
    unranked = 0;
  const ips = new Map(),
    ports = new Map(),
    countries = new Map();
  const responses = { 401: new Map(), 403: new Map(), 404: new Map() };
  const routes = { 401: new Map(), 403: new Map(), 404: new Map() };
  const groups = { private: 0, public: 0, other: 0 },
    http = { 401: 0, 403: 0, 404: 0 };
  const start = now - days * DAY;
  const bars = Array(days === 1 ? 24 : days).fill(0);
  let total = 0;
  function record(e) {
    if (e.time < start || e.time > now) return;
    if (e.status) {
      http[e.status]++;
      const clients = responses[e.status];
      if (!clients.has(e.ip) && clients.size >= MAX_ADDRESSES) {
        unranked++;
        return;
      }
      add(clients, e.ip);
      const clientsForStatus = routes[e.status];
      if (!clientsForStatus.has(e.ip)) clientsForStatus.set(e.ip, new Map());
      const targets = clientsForStatus.get(e.ip);
      const key = JSON.stringify([e.method, e.scheme, e.host, e.path, e.upstream]);
      if (!targets.has(key)) {
        if (targets.size >= MAX_PER_CLIENT || retained >= MAX_ROUTES) {
          omitted++;
          return;
        }
        retained++;
      }
      const row = targets.get(key) ?? {
        method: e.method,
        scheme: e.scheme,
        host: e.host,
        path: e.path,
        upstream: e.upstream,
        n: 0,
        last: 0,
      };
      row.n++;
      row.last = Math.max(row.last, e.time);
      targets.set(key, row);
      return;
    }
    total++;
    bars[Math.min(bars.length - 1, Math.floor(((e.time - start) * bars.length) / (days * DAY)))]++;
    if (ips.size < MAX_ADDRESSES || ips.has(e.ip)) add(ips, e.ip);
    else unranked++;
    if (e.port) add(ports, e.port);
    const type = scope(e.ip);
    groups[type]++;
    if (type === 'public') add(countries, lookup(e.ip));
  }
  function finish() {
    const sources = sorted(ips).map(([ip, n]) => {
      const group = scope(ip);
      return [ip, n, group, group === 'public' ? lookup(ip) : ''];
    });
    const byStatus = Object.fromEntries(
      Object.entries(responses).map(([code, map]) => [
        code,
        sorted(map).map(([ip, n]) => [
          ip,
          n,
          [...routes[code].get(ip).values()].sort((a, b) => b.n - a.n || b.last - a.last),
        ]),
      ]),
    );
    return {
      total,
      groups,
      http,
      bars,
      ports: top(ports),
      countries: top(countries),
      sources,
      byStatus,
      omitted,
      unranked,
    };
  }

  return { record, finish };
}
export function summarize(events, days, now, lookup) {
  const stats = windowStats(days, now, lookup);
  for (const event of events) stats.record(event);
  return stats.finish();
}

export function collect(now, lookup, logs = '/logs', proxy = '/proxy') {
  const result = { time: now, windows: {}, errors: [], skipped: 0 };
  const memo = new Map();
  function country(ip) {
    if (memo.has(ip)) return memo.get(ip);
    const label = lookup(ip);
    if (memo.size < MAX_ADDRESSES) memo.set(ip, label);
    return label;
  }
  const windows = [1, 7, 30].map((days) => [days, windowStats(days, now, country)]);
  for (const [name, dir, pattern, parse] of [
    ['UFW', logs, /^ufw\.log$/, firewall],
    ['Nginx', proxy, /^[\w-]+_access\.log$/, web],
  ]) {
    try {
      const files = rotatedLogs(fs.readdirSync(dir), (f) => pattern.test(f));
      if (!files.some((f) => f.endsWith('.log'))) result.errors.push(name);
      for (const file of files) {
        const path = dir + '/' + file;
        try {
          readLog(path, (lines) => {
            for (const line of lines) {
              if (line.length > 16384) {
                result.skipped++;
                continue;
              }
              let event;
              try {
                event = parse(line);
              } catch {
                result.skipped++;
                continue;
              }
              if (event && event.time >= now - RETENTION)
                for (const [, stats] of windows) stats.record(event);
            }
          });
        } catch (err) {
          logError(name + ' log', err);
          if (!result.errors.includes(name)) result.errors.push(name);
        }
      }
    } catch (err) {
      logError(name + ' directory', err);
      result.errors.push(name);
    }
  }
  for (const [days, stats] of windows) result.windows[days] = stats.finish();
  return result;
}

if (import.meta.main) {
  const lookup = countryLookup(gunzipSync(fs.readFileSync('/app/country.csv.gz')));
  for (;;) {
    const data = collect(Date.now(), lookup);
    fs.writeFileSync('/traffic/new', JSON.stringify(data));
    fs.renameSync('/traffic/new', '/traffic/current');
    await sleep(MINUTE);
  }
}
