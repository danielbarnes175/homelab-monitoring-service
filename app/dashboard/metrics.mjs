export const levels = ['critical', 'high', 'warning', 'info'];
export const sshMetrics = [
  ['tailscale', 'Tailscale SSH'],
  ['attempts', 'OpenSSH attempts', 'auth'],
  ['accepted', 'OpenSSH logins', 'auth'],
  ['failed', 'Failed logins', 'auth'],
  ['found', 'Fail2ban hits', 'fail2ban'],
  ['bans', 'Bans', 'fail2ban'],
  ['blocked', 'Port 22 blocks', 'ufw'],
];
export const firewallMetrics = [
  ['all', 'UFW blocks'],
  ['public', 'Public blocks'],
  ['private', 'Private blocks'],
  ['other', 'Other blocks'],
];
export const webMetrics = [
  ['401', '401 · Unauthorized'],
  ['403', '403 · Forbidden'],
  ['404', '404 · Not found'],
];
export const rankings = new Map([...sshMetrics, ...firewallMetrics, ...webMetrics]);
