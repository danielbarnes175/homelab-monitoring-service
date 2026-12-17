import { MINUTE, SCAN_MAX_AGE } from '../shared/common.mjs';
import { state } from '../shared/state.mjs';
import fs from 'node:fs';
import { json } from '../shared/host.mjs';

export function scanner(monitor, path = '/reports/current') {
  if (!fs.existsSync(path) && monitor.now - monitor.get(state.monitor.start) < 40 * MINUTE) return;
  const report = json(path);
  if (report.time !== monitor.get(state.scanner.report)) {
    for (const match of report.findings) monitor.event('critical', 'Malware signature', match);
    if (!report.updated)
      monitor.event(
        'warning',
        'Signature update failed',
        'Check the updater logs. The scanner found no update record from the last 24 hours.',
      );
    if (!report.ok)
      monitor.event('warning', 'Malware scan failed', 'Check the scanner logs for errors.');
    monitor.put(state.scanner.report, report.time);
    if (report.ok) monitor.put(state.scanner.success, report.time);
  }
  // Return a degraded result after recording findings so the transaction commits.
  return (
    report.ok === true &&
    report.updated === true &&
    Number.isFinite(report.time) &&
    monitor.now - report.time <= SCAN_MAX_AGE
  );
}
