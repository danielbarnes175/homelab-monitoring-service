import { state } from '../shared/state.mjs';
import { read, proc } from '../shared/host.mjs';

export function network(monitor) {
  const ports = {};
  for (const type of ['tcp', 'tcp6', 'udp', 'udp6']) {
    for (const line of read(proc + '1/net/' + type)
      .split('\n')
      .slice(1)) {
      const [, local, remote, socketState] = line.trim().split(/\s+/);
      const [addr, hex] = local.split(':');
      const port = parseInt(hex, 16);
      if (socketState === '01' && type.startsWith('tcp')) {
        const ip = decodeIP(remote.split(':')[0]);
        if (monitor.config.poolIPs.includes(ip))
          monitor.event('high', 'Mining pool connection', ip);
      }
      if (type.startsWith('udp') ? socketState !== '07' || port >= 32768 : socketState !== '0A')
        continue;
      const ip = decodeIP(addr);
      if (ip.startsWith('127.') || ip === '::1' || ip.startsWith('fe80:')) continue;
      ports[type + ' ' + ip + ' port ' + port] = true;
    }
  }
  monitor.snapshot(state.host.ports, ports, 'New non-loopback listener', 'high', false);
}
export function decodeIP(hex) {
  const bytes = Buffer.concat(hex.match(/.{8}/g).map((s) => Buffer.from(s, 'hex').reverse()));
  if (bytes.length === 4) return [...bytes].join('.');
  return new URL('http://[' + bytes.toString('hex').match(/..../g).join(':') + ']/').hostname.slice(
    1,
    -1,
  );
}
