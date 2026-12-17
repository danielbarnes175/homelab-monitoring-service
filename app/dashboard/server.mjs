import { SECOND, logError } from '../shared/common.mjs';
import { createServer, request } from 'node:http';
import { readFileSync, statSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { report } from './report.mjs';
import { render } from './render.mjs';

const client = readFileSync(new URL('client.mjs', import.meta.url));
const css = readFileSync(new URL('dashboard.css', import.meta.url));
export { report, render };
let cachedTraffic;
export function trafficReport(path = '/traffic/current') {
  try {
    const st = statSync(path);
    const key = [path, st.dev, st.ino, st.mtimeMs, st.size].join(':');
    if (cachedTraffic?.key === key) return cachedTraffic.data;
    cachedTraffic = undefined;
    const data = optionalReport(path, 'Traffic report');
    if (data) cachedTraffic = { key, data };
    return data;
  } catch (err) {
    if (err.code !== 'ENOENT') logError('Traffic report', err);
  }
}
function optionalReport(path, operation) {
  try {
    return JSON.parse(readFileSync(path, 'utf8'));
  } catch (err) {
    if (err.code !== 'ENOENT') logError(operation, err);
  }
}
export function clearRequest(req, res, path = '/data/events.sock') {
  const scheme = req.headers['x-forwarded-proto'] === 'https' ? 'https' : 'http';
  if (
    req.headers.origin !== scheme + '://' + req.headers.host ||
    req.headers['x-clear-events'] !== 'confirm'
  )
    return res.writeHead(403).end();
  const operation = request(
    { socketPath: path, path: '/clear', method: 'POST', agent: false, timeout: 5 * SECOND },
    (result) => {
      let count = '';
      result.on('data', (chunk) => (count += chunk));
      result.on('end', () => {
        if (result.statusCode !== 200 || !/^\d+$/.test(count))
          return res.writeHead(result.statusCode === 409 ? 409 : 503).end();
        res
          .writeHead(200, { 'Content-Type': 'application/json' })
          .end(JSON.stringify({ deleted: Number(count) }));
      });
    },
  );
  operation.on('timeout', () => operation.destroy(Error('Timeout')));
  operation.on('error', () => res.writeHead(503).end());
  operation.end();
}

export function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'",
  );
  res.setHeader('Referrer-Policy', 'same-origin');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  if (req.method === 'POST' && req.url === '/events/clear') return clearRequest(req, res);
  if (req.method !== 'GET') return res.writeHead(405).end();
  let db;
  try {
    const url = new URL(req.url, 'http://localhost');
    if (url.pathname === '/dashboard-client.mjs')
      return res.writeHead(200, { 'Content-Type': 'text/javascript' }).end(client);
    if (url.pathname === '/dashboard.css')
      return res.writeHead(200, { 'Content-Type': 'text/css' }).end(css);
    if (url.pathname !== '/') return res.writeHead(404).end();
    db = new DatabaseSync('/data/monitor.db', { readOnly: true });
    db.exec('PRAGMA busy_timeout=1000; BEGIN');
    const data = report(db, url.searchParams);
    db.exec('COMMIT');
    const scan = optionalReport('/reports/current', 'Scan report');
    const traffic = trafficReport();
    const html = render(data, scan, Date.now(), traffic);
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }).end(html);
  } catch (err) {
    logError('Dashboard report', err);
    res.writeHead(503).end('The dashboard cannot read the report. Check the monitor. Try again.');
  } finally {
    db?.close();
  }
}
if (import.meta.main) createServer(handler).listen(8787, '0.0.0.0');
