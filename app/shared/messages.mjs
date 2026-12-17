import { DAY } from './common.mjs';

// Keep the event names stable so users can search earlier records.
const guidance = new Map([
  ['SSH failures', 'Check the source address in the SSH journal.'],
  ['Unexpected sudo', 'Check which account requested root access.'],
  ['Protected file', 'Compare the file with the last version you trust.'],
  ['Local account', 'Check the account change against your maintenance records.'],
  ['Privileged membership', 'Check the change to this account’s permissions.'],
  ['Log removed or truncated', 'Check the log rotation schedule.'],
  ['Container started or image changed', 'Compare the container and image with your Compose file.'],
  ['Docker exposure', 'Check the container privileges, mounts and ports.'],
  ['Miner process name', 'The process name matches a known miner. Check the executable.'],
  [
    'Sustained CPU',
    'Check the workload. High CPU use alone does not prove that a miner is present.',
  ],
  ['Temporary executable', 'Check why the process uses a temporary path.'],
  [
    'Mining pool connection',
    'The address matches an entry in poolIPs. Check which process made the connection.',
  ],
  ['New non-loopback listener', 'Check which service opened the port.'],
  ['Malware signature', 'ClamAV found a signature match. The scanner left the file in place.'],
  ['Monitoring gap', 'Check the monitor logs for the cause of the delay.'],
  ['Check failed', 'Check the monitor logs for errors.'],
]);

export function advice(event) {
  if (event.kind === 'SSH login' || event.kind === 'Tailscale SSH login') {
    if (event.level === 'critical')
      return 'The root account logged in. Check who started the session.';
    if (event.level === 'high')
      return 'The monitor has no recent login from this address. Check the source address.';
    return 'The address matches a trusted network or a recent login.';
  }
  return guidance.get(event.kind) ?? '';
}

export const count = (n, noun, plural = noun + 's') => n + ' ' + (n === 1 ? noun : plural);
export const timeUTC = (t) => new Date(t).toISOString().slice(0, 19).replace('T', ' ') + ' UTC';

export function notification(e, host) {
  const summary = e.kind === 'Daily summary';
  const title = summary
    ? 'Daily summary for ' + new Date(e.t - DAY).toISOString().slice(0, 10) + ' UTC'
    : e.kind;
  return [
    '**' + e.level.toUpperCase() + ' | ' + title + '**',
    'Host `' + host + '`',
    summary ? e.detail : '`' + e.detail + '`',
    advice(e),
    'Recorded ' + timeUTC(e.t) + (summary ? '' : ' · ' + count(e.n, 'occurrence')),
  ]
    .filter(Boolean)
    .join('\n');
}
