import { SECOND, MINUTE, HOUR, DAY, MIB, logError } from '../shared/common.mjs';
import fs from 'node:fs';
import { spawnSync } from 'node:child_process';
import { setTimeout as sleep } from 'node:timers/promises';

const save = (report) => {
  fs.writeFileSync('/reports/tmp', JSON.stringify(report));
  fs.renameSync('/reports/tmp', '/reports/current');
};
for (;;) {
  let previous = {};
  try {
    previous = JSON.parse(fs.readFileSync('/reports/current'));
  } catch (err) {
    if (err.code !== 'ENOENT') logError('Previous scan', err);
  }
  const due = previous.ok ? previous.time + DAY - Date.now() : 0;
  if (due > 0) await sleep(due);
  for (let i = 0; i < 60 && !fs.existsSync('/var/lib/clamav/updated'); i++) await sleep(2 * SECOND);
  const updated =
    fs.statSync('/var/lib/clamav/updated', { throwIfNoEntry: false })?.mtimeMs > Date.now() - DAY;
  const result = spawnSync(
    'clamscan',
    [
      '--recursive',
      '--infected',
      '--no-summary',
      '/targets/tmp',
      '/targets/var-tmp',
      '/targets/shm',
      '/targets/bin',
    ],
    { encoding: 'utf8', timeout: 30 * MINUTE, maxBuffer: 8 * MIB },
  );
  if (result.error) logError('ClamAV scan', result.error);
  const findings = (result.stdout || '').split('\n').filter((line) => line.endsWith(' FOUND'));
  const report = { time: Date.now(), ok: [0, 1].includes(result.status), updated, findings };
  console.log({ ok: report.ok, updated: report.updated, matches: findings.length });
  save(report);
  if (!report.ok) await sleep(HOUR);
}
