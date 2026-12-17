// Keep existing on-disk keys so older dashboards and stored baselines keep working.
export const state = {
  ssh: {
    failures: 'ssh.failures',
    seen: 'seen',
    stats: 'sshStats',
    tailscale: 'tailscale',
    fail2ban: 'fail2banProcess',
  },
  monitor: {
    failures: 'failures',
    start: 'start',
    last: 'last',
    digest: 'digest',
    delivery: 'delivery',
    retry: 'discord.retry',
  },
  journal: { time: 'journalTime', cursors: 'cursors', logs: 'logs' },
  files: { baseline: 'files', denied: 'denied', accounts: 'accounts', admins: 'admins' },
  docker: { containers: 'containers', risks: 'risks', absent: 'absent' },
  host: { cpu: 'cpu', ports: 'ports' },
  scanner: { report: 'report', success: 'scanOK' },
};
export function readState(db, key, fallback) {
  const row = db.prepare('SELECT v FROM state WHERE k=?').get(key);
  if (!row) return fallback;
  const value = JSON.parse(row.v);
  if (key === state.monitor.failures && !Array.isArray(value)) return [];
  if (key === state.ssh.failures && (!value || typeof value !== 'object' || Array.isArray(value)))
    return {};
  return value;
}
export function queueStats(db) {
  return db
    .prepare(
      `SELECT count(*) depth,min(t) oldest FROM (
 SELECT t FROM events WHERE sent=0 UNION ALL SELECT t FROM pending)`,
    )
    .get();
}
