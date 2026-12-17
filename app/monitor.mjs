import {
  SECOND,
  MINUTE,
  HOUR,
  DAY,
  RETENTION,
  MONITOR_MAX_AGE,
  STATS_MAX_AGE,
  logError,
} from './shared/common.mjs';
import { state, queueStats } from './shared/state.mjs';
import { collectSSH } from './checks/ssh-stats.mjs';
import { createServer } from 'node:http';
import fs from 'node:fs';
import { BlockList, isIP } from 'node:net';
import { setTimeout as sleep } from 'node:timers/promises';
import { read, json } from './shared/host.mjs';
import { loadConfig, readWebhook } from './config.mjs';
import { EventStore } from './events.mjs';
import { auth, tailscale, journal } from './checks/authentication.mjs';
import { files } from './checks/files.mjs';
import { docker } from './checks/docker.mjs';
import { processes } from './checks/processes.mjs';
import { network } from './checks/network.mjs';
import { scanner } from './checks/scanner.mjs';
import { deliver, deliveryLoop } from './notifications.mjs';

const iso = (t) => new Date(t).toISOString();

export { decodeIP } from './checks/network.mjs';
const checks = { journal, tailscale, files, docker, processes, network, scanner };
export class Monitor extends EventStore {
  constructor(dbPath, config) {
    super(dbPath);
    this.config = config;
    this.trust = new BlockList();
    for (const cidr of config.trustedNetworks) {
      const [ip, bits] = cidr.split('/');
      const type = isIP(ip) === 6 ? 'ipv6' : 'ipv4';
      if (bits) this.trust.addSubnet(ip, Number(bits), type);
      else this.trust.addAddress(ip, type);
    }
  }
  auth(msg, when) {
    return auth(this, msg, when);
  }
  tailscale(reader) {
    return tailscale(this, reader);
  }
  docker(data) {
    return docker(this, data);
  }
  deliver(url) {
    return deliver(this, url);
  }
  async tick({
    checks: activeChecks = checks,
    readSecret = readWebhook,
    collectStats = collectSSH,
  } = {}) {
    this.now = Date.now();
    if (!this.get(state.monitor.start)) this.put(state.monitor.start, this.now);
    const last = this.get(state.monitor.last, this.now);
    if (this.now - last > 2 * MINUTE)
      this.event('high', 'Monitoring gap', Math.round((this.now - last) / 1000) + ' seconds');
    const failures = [];
    const fail = (key) => {
      failures.push(key);
      if (this.now - this.get('error:' + key, 0) > HOUR) {
        this.event('warning', 'Check failed', key);
        this.put('error:' + key, this.now);
      }
    };
    for (const [key, check] of Object.entries(activeChecks)) {
      let result;
      this.db.exec('BEGIN');
      try {
        result = check(this);
        this.db.exec('COMMIT');
      } catch (err) {
        this.db.exec('ROLLBACK');
        logError(key, err);
        fail(key);
        continue;
      }
      if (result === false) fail(key);
    }
    // Keep historical counts separate from live alerts. Never replay old logins to Discord.
    let latest = this.get(state.ssh.stats);
    if (
      !Number.isFinite(latest?.time) ||
      latest.time > this.now ||
      this.now - latest.time >= MINUTE
    ) {
      try {
        const stats = collectStats(this.now);
        if (!Number.isFinite(stats.time) || this.now - stats.time > STATS_MAX_AGE)
          throw Error('Stale statistics');
        this.put(state.ssh.stats, stats);
        latest = stats;
      } catch (err) {
        logError('SSH statistics', err);
        fail('sshStats');
      }
    }
    if (latest?.missing?.length && !failures.includes('sshStats')) fail('sshStats');
    // Avoid reusing an in-flight event ID before delivery is acknowledged.
    if (!this.delivering) {
      this.db.prepare('DELETE FROM events WHERE t<?').run(this.now - RETENTION);
      this.db.prepare('DELETE FROM pending WHERE t<?').run(this.now - RETENTION);
    }
    const midnight = Math.floor(this.now / DAY) * DAY;
    if (this.get(state.monitor.digest, midnight) !== midnight) {
      const counts = this.db
        .prepare('SELECT level,sum(n) AS n FROM events WHERE t>=? AND t<? GROUP BY level')
        .all(midnight - DAY, midnight);
      this.event(
        'info',
        'Daily summary',
        counts.map((c) => c.n + ' ' + c.level).join(', ') || 'The monitor recorded no events.',
      );
    }
    this.put(state.monitor.digest, midnight);
    try {
      this.webhook = readSecret();
    } catch (err) {
      this.webhook = '';
      logError('Discord secret', err);
      fail('discord');
    }
    this.put(state.monitor.delivery, { discord: !!this.webhook });
    const retry = this.get(state.monitor.retry, {});
    if (this.webhook && (retry.until || retry.deferred)) fail('discord');
    this.put(state.monitor.failures, failures);
    this.put(state.monitor.last, this.now);
    return failures.length === 0;
  }
}

// The dashboard has a read-only database mount. This socket accepts one operation.
export function eventControl(m, path) {
  if (fs.lstatSync(path, { throwIfNoEntry: false })?.isSocket()) fs.unlinkSync(path);
  return createServer((req, res) => {
    if (req.method !== 'POST' || req.url !== '/clear') return res.writeHead(403).end();
    if (m.delivering) return res.writeHead(409).end();
    try {
      res.end(String(m.clearEvents()));
    } catch (err) {
      logError('Clear events', err);
      res.writeHead(503).end();
    }
  }).listen(path);
}
if (import.meta.main) {
  process.umask(0o077);
  const m = new Monitor('/data/monitor.db', loadConfig('/app/config.json', process.env.HOST_USER));
  const mode = process.argv[2];
  if (mode === 'run') {
    eventControl(m, '/data/events.sock');
    void deliveryLoop(m);
    // Wait until the inventory includes this container.
    if (!m.get(state.docker.containers)) {
      const host = read('/etc/hostname');
      for (let i = 0; i < 25; i++) {
        try {
          if (json('/inventory/current').containers.some((c) => c.id.startsWith(host))) break;
        } catch {
          /* The first inventory may be unavailable. */
        }
        await sleep(1000);
      }
    }
    for (;;) {
      await m.tick();
      await sleep(20 * SECOND);
    }
  } else if (mode === 'health') {
    process.exitCode =
      Date.now() - m.get(state.monitor.last, 0) < MONITOR_MAX_AGE &&
      !m.get(state.monitor.failures, []).length
        ? 0
        : 1;
  } else if (mode === 'events') {
    const rows = m.db
      .prepare(
        "SELECT * FROM events WHERE instr(lower(level||' '||kind||' '||detail),lower(?)) ORDER BY id DESC LIMIT 200",
      )
      .all(process.argv.slice(3).join(' '));
    for (const e of rows)
      console.log(iso(e.t), e.level, e.kind, e.detail, 'x' + e.n, e.sent ? 'delivered' : 'pending');
  } else if (mode === 'status') {
    for (const key of [state.monitor.start, state.monitor.last, state.scanner.success])
      console.log(key, m.get(key) ? iso(m.get(key)) : 'never');
    for (const key of [
      state.docker.containers,
      state.host.ports,
      state.files.baseline,
      state.host.cpu,
    ])
      console.log(key, Object.keys(m.get(key, {})).length);
    for (const key of [state.monitor.failures, state.files.denied, state.monitor.delivery])
      console.log(key, m.get(key));
    const queue = queueStats(m.db);
    console.log('pending', queue.depth, 'oldest', queue.oldest ? iso(queue.oldest) : 'none');
  } else throw Error('Select run, status, events or health.');
}
