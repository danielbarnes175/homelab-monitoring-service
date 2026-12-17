import { DAY } from '../shared/common.mjs';
import { rankings, levels } from './metrics.mjs';
import { state, queueStats, readState } from '../shared/state.mjs';

const size = 40;

export function report(db, params, now = Date.now()) {
  const get = (key) => readState(db, key, null);
  const days = [1, 7, 30].includes(+params.get('days')) ? +params.get('days') : 7;
  const q = (params.get('q') || '').trim().slice(0, 120);
  const level = levels.includes(params.get('level')) ? params.get('level') : '';
  const start = now - days * DAY;
  const where = " WHERE t>=? AND (?='' OR level=?) AND instr(lower(kind||' '||detail),lower(?))>0";
  const args = [start, level, level, q];
  const query = (fields, tail = '') =>
    db.prepare('SELECT ' + fields + ' FROM events' + where + tail);
  const counts = query(
    'count(*) rows, coalesce(sum(n),0) total, coalesce(sum(sent=0),0) pending',
  ).get(...args);
  const pages = Math.max(1, Math.ceil(counts.rows / size));
  const page = Math.min(pages, Math.max(1, parseInt(params.get('page'), 10) || 1));
  const events = query(
    't,level,kind,detail,n,sent',
    ' ORDER BY t DESC,id DESC LIMIT ? OFFSET ?',
  ).all(...args, size, (page - 1) * size);
  const bins = days === 1 ? 24 : days;
  const width = (days * DAY) / bins;
  const bars = Array.from({ length: bins }, (_, i) => ({ time: start + i * width, total: 0 }));
  const sums = Object.fromEntries(levels.map((l) => [l, 0]));
  for (const row of query(
    'cast((t-?)/? AS integer) bucket,level,sum(n) n',
    ' GROUP BY bucket,level',
  ).all(start, width, ...args)) {
    const bar = bars[Math.min(row.bucket, bins - 1)];
    bar[row.level] = row.n;
    bar.total += row.n;
    sums[row.level] += row.n;
  }
  const top = query('kind,sum(n) n', ' GROUP BY kind ORDER BY n DESC,kind LIMIT 5').all(...args);
  const rank = rankings.has(params.get('rank')) ? params.get('rank') : '';
  const offset = Math.max(0, parseInt(params.get('offset'), 10) || 0);
  const ports = get(state.host.ports);
  const sshPort = ports && Object.keys(ports).some((key) => /^tcp6? .* port 22$/.test(key));
  return {
    days,
    q,
    level,
    page,
    pages,
    events,
    counts,
    bars,
    sums,
    top,
    rank,
    offset,
    sshStats: get(state.ssh.stats),
    last: get(state.monitor.last),
    sshPort,
    fail2banProcess: get(state.ssh.fail2ban),
    tailscale: get(state.ssh.tailscale),
    failures: get(state.monitor.failures) || [],
    denied: get(state.files.denied) || [],
    queue: queueStats(db),
    delivery: get(state.monitor.delivery) || {},
    files: Object.keys(get(state.files.baseline) || {}).length,
    containers:
      Object.keys(get(state.docker.containers) || {}).length -
      Object.keys(get(state.docker.absent) || {}).length,
  };
}
