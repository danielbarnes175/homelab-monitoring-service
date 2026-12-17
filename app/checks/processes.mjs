import { MONITOR_MAX_AGE } from '../shared/common.mjs';
import { state } from '../shared/state.mjs';
import fs from 'node:fs';
import { read, proc } from '../shared/host.mjs';

export function processes(monitor) {
  const previous = monitor.get(state.host.cpu, {});
  const current = {};
  let fail2ban = false;
  for (const pid of fs.readdirSync(proc).filter((p) => /^\d+$/.test(p))) {
    const path = proc + pid + '/';
    try {
      const name = read(path + 'comm');
      if (name === 'fail2ban-server') fail2ban = true;
      const raw = read(path + 'stat');
      const stat = raw.slice(raw.lastIndexOf(')') + 2).split(' ');
      const key = pid + '-' + stat[19];
      const total = Number(stat[11]) + Number(stat[12]);
      const [last, used, since] = previous[key] ?? [monitor.now, total, monitor.now];
      const delta = monitor.now - last;
      // Linux reports CPU time in ticks. This host uses 100 ticks per second.
      const busy =
        delta > 0 &&
        delta <= MONITOR_MAX_AGE &&
        ((total - used) * 1000) / delta >= monitor.config.cpuPercent;
      current[key] = [monitor.now, total, busy ? since : monitor.now];
      const origin = () => {
        const id = read(path + 'cgroup').match(/[0-9a-f]{64}/)?.[0];
        return (
          ' pid ' + pid + (id ? ' container ' + (monitor.names?.get(id) ?? id.slice(0, 12)) : '')
        );
      };
      if (monitor.config.miners.includes(name.toLowerCase()))
        monitor.event('critical', 'Miner process name', name + origin());
      if (
        busy &&
        monitor.now - since >= monitor.config.cpuSeconds * 1000 &&
        !monitor.config.ignoreCPU.includes(name)
      )
        monitor.event('warning', 'Sustained CPU', name + origin());
      let exe;
      try {
        exe = fs.readlinkSync(path + 'exe');
      } catch {
        const fd = fs.openSync(path + 'cmdline', 'r');
        const buf = Buffer.alloc(256);
        try {
          fs.readSync(fd, buf);
        } finally {
          fs.closeSync(fd);
        }
        exe = buf.toString().split('\0', 1)[0];
      }
      if (/^\/(tmp\/|dev\/shm\/|var\/tmp\/|memfd:)/.test(exe))
        monitor.event('high', 'Temporary executable', name + origin());
    } catch {
      /* The process can stop. The kernel can also block access to its files. */
    }
  }
  if (!Object.keys(current).length) throw Error('The monitor found no process data.');
  monitor.put(state.host.cpu, current);
  monitor.put(state.ssh.fail2ban, fail2ban);
}
