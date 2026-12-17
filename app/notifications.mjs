import { SECOND, MINUTE, logError } from './shared/common.mjs';
import { state } from './shared/state.mjs';
import { notification } from './shared/messages.mjs';
import { clean } from './events.mjs';
import { read } from './shared/host.mjs';
import { setTimeout as sleep } from 'node:timers/promises';

async function retryDelay(response) {
  const header = response.headers.get('retry-after');
  const seconds = Number(header);
  let delay = Number.isFinite(seconds) ? seconds * SECOND : Date.parse(header) - Date.now();
  if (response.status === 429) {
    const body = await response.json().catch(() => null);
    delay = Math.max(delay || 0, (Number(body?.retry_after) || 0) * SECOND);
  }
  return Number.isFinite(delay) ? Math.max(0, Math.ceil(delay)) : 0;
}

// Select again after each send so new critical events can overtake a backlog.
export async function deliver(
  monitor,
  url,
  { send = fetch, hostname = () => read('/host/etc/hostname') } = {},
) {
  if (!url) return false;
  if (!/^https:\/\/discord\.com\/api\/webhooks\/\d+\/[\w.-]+$/.test(url))
    throw Error('Invalid Discord endpoint');
  // Temporarily set aside payload-specific rejections while other messages drain.
  monitor.db.exec(
    'CREATE TEMP TABLE IF NOT EXISTS deferred(queued INTEGER,id INTEGER,t INTEGER,until INTEGER,PRIMARY KEY(queued,id,t))',
  );
  const now = Date.now();
  monitor.db.prepare('DELETE FROM deferred WHERE until<=?').run(now);
  const e = monitor.db
    .prepare(
      `SELECT * FROM (
 SELECT id,t,level,kind,detail,n,0 AS queued FROM events WHERE sent=0
 UNION ALL SELECT id,t,level,kind,detail,n,1 FROM pending
 ) AS alerts WHERE NOT EXISTS (SELECT 1 FROM deferred d WHERE d.queued=alerts.queued AND d.id=alerts.id AND d.t=alerts.t)
 ORDER BY level='critical' DESC,level='high' DESC,level='warning' DESC,t,id LIMIT 1`,
    )
    .get();
  if (!e) return false;
  const content = notification(e, clean(hostname()));
  const res = await send(url, {
    method: 'POST',
    redirect: 'error',
    signal: AbortSignal.timeout(5 * SECOND),
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ content, allowed_mentions: { parse: [] } }),
  });
  if (!res.ok) {
    if (res.status === 400 || res.status === 413) {
      monitor.db
        .prepare('INSERT OR REPLACE INTO deferred VALUES(?,?,?,?)')
        .run(e.queued, e.id, e.t, now + 5 * MINUTE);
      logError('Discord payload', { code: 'HTTP_' + res.status });
      return true;
    }
    const err = Error('Discord rejected alert');
    err.retryAfter = await retryDelay(res);
    throw err;
  }
  monitor.db
    .prepare(e.queued ? 'DELETE FROM pending WHERE id=?' : 'UPDATE events SET sent=1 WHERE id=?')
    .run(e.id);
  return true;
}

export async function deliveryStep(monitor, url, options = {}) {
  const previous = monitor.get(state.monitor.retry, {});
  if (previous.until > Date.now()) return Math.min(previous.until - Date.now(), MINUTE);
  monitor.delivering = true;
  try {
    const sent = await deliver(monitor, url, options);
    const deferred = !!monitor.db.prepare('SELECT 1 FROM deferred LIMIT 1').get();
    if (previous.until || deferred !== !!previous.deferred)
      monitor.put(state.monitor.retry, { deferred });
    return sent ? 500 : 2 * SECOND;
  } catch (err) {
    logError('Discord delivery', err);
    const backoff = Math.min((previous.backoff || SECOND) * 2, 5 * MINUTE);
    const delay = Math.max(backoff, err.retryAfter || 0);
    monitor.put(state.monitor.retry, { backoff, until: Date.now() + delay });
    return Math.min(delay, MINUTE);
  } finally {
    monitor.delivering = false;
  }
}

export async function deliveryLoop(monitor) {
  for (;;) {
    const delay = monitor.webhook ? await deliveryStep(monitor, monitor.webhook) : 2 * SECOND;
    await sleep(delay);
  }
}
