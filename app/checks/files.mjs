import { matchesGlob as pathMatches } from 'node:path';
import { MONITOR_MAX_AGE } from '../shared/common.mjs';
import { state } from '../shared/state.mjs';
import fs from 'node:fs';
import { fingerprint } from '../shared/fingerprints.mjs';
import { read, json } from '../shared/host.mjs';

export function files(monitor, root = '/host', readSSH = () => json('/checks/current')) {
  const hashes = {};
  const denied = [];
  const { watch, sshPaths } = monitor.config;
  const required = sshPaths.filter((path) => watch.some((pattern) => pathMatches(path, pattern)));
  if (required.length) {
    let report;
    try {
      report = readSSH();
    } catch {
      /* Report missing during startup or helper failure. */
    }
    for (const path of required) {
      if (
        Number.isFinite(report?.time) &&
        monitor.now - report.time <= MONITOR_MAX_AGE &&
        Array.isArray(report.hashes?.[path])
      )
        hashes[path] = report.hashes[path];
      else denied.push(path);
    }
  }
  const patterns = watch.filter((p) => !sshPaths.includes(p));
  for (const file of patterns.length ? fs.globSync(patterns.map((p) => root + p)) : []) {
    const path = file.slice(root.length);
    if (sshPaths.includes(path)) continue;
    try {
      const st = fs.lstatSync(file);
      if (st.isSymbolicLink()) hashes[path] = fs.readlinkSync(file);
      else if (st.isFile()) {
        hashes[path] = fingerprint(file);
      }
    } catch {
      denied.push(path);
    }
  }
  for (const path of monitor.config.requiredFiles ?? [])
    if (!Object.hasOwn(hashes, path) && !denied.includes(path)) denied.push(path);
  denied.sort();
  // Keep the last known fingerprint until coverage returns.
  const previous = monitor.get(state.files.baseline, {});
  for (const path of denied) if (Object.hasOwn(previous, path)) hashes[path] = previous[path];
  if (denied.length && JSON.stringify(denied) !== JSON.stringify(monitor.get(state.files.denied)))
    monitor.event(
      'warning',
      'Incomplete file access',
      'Incomplete checks for ' +
        denied.length +
        ' file paths. Check permissions and the ssh-files service.',
    );
  monitor.put(state.files.denied, denied);
  monitor.snapshot(state.files.baseline, hashes, 'Protected file');
  const accounts = Object.create(null),
    admins = Object.create(null);
  for (const line of read(root + '/etc/passwd').split('\n')) {
    const [user, , uid, gid] = line.split(':');
    accounts[user] = [uid, gid];
    if (uid === '0') admins[user] = true;
  }
  for (const line of read(root + '/etc/group').split('\n')) {
    const [group, , , users] = line.split(':');
    if (['sudo', 'docker', 'lxd', 'root'].includes(group))
      for (const u of users.split(',').filter(Boolean)) admins[group + '/' + u] = true;
  }
  monitor.snapshot(state.files.accounts, accounts, 'Local account');
  monitor.snapshot(state.files.admins, admins, 'Privileged membership');
  return denied.length === 0;
}
