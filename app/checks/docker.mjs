import { SECOND, DAY } from '../shared/common.mjs';
import { state } from '../shared/state.mjs';
import { json } from '../shared/host.mjs';

const INVENTORY_MAX_AGE = 90 * SECOND;
export function docker(monitor, data = json('/inventory/current')) {
  if (monitor.now - data.time > INVENTORY_MAX_AGE)
    throw Error('The Docker inventory is more than 90 seconds old.');
  const running = Object.create(null),
    risks = {};
  monitor.names = new Map();
  for (const c of data.containers) {
    running[c.name] = c.imageId ? { image: c.image, id: c.imageId } : c.image;
    monitor.names.set(c.id, c.name);
    if (c.privileged) risks[c.name + ' privileged'] = true;
    for (const [src, dst, rw] of c.mounts) risks[c.name + ' mount ' + src + ' -> ' + dst] = rw;
    for (const [ip, p, type, target] of c.ports)
      risks[c.name + ' ' + ip + ':' + p + '/' + type + ' -> ' + target] = true;
  }
  const previous = monitor.get(state.docker.containers);
  const known = monitor.get(state.docker.risks, {});
  const absent = monitor.get(state.docker.absent, {});
  if (previous) {
    for (const [name, image] of Object.entries(running)) {
      delete absent[name];
      const old = previous[name];
      // Old snapshots stored only the repository. Establish IDs without a fleet-wide alert.
      const changed =
        typeof old === 'string' && image.id
          ? old !== image.image && old !== image.image.split('@')[0].replace(/:[^/]+$/, '')
          : old?.id && image.id
            ? old.id !== image.id
            : (old?.image ?? old) !== (image.image ?? image);
      if (changed) monitor.event('info', 'Container started or image changed', name);
      const changes = Object.keys(risks)
        .filter((k) => k.startsWith(name + ' ') && known[k] !== risks[k])
        .sort(
          (a, b) =>
            Number(/privileged|docker.sock/.test(b)) - Number(/privileged|docker.sock/.test(a)),
        );
      if (changes.length) {
        const labels = changes.map(
          (k) => k.slice(name.length + 1) + (risks[k] === false ? ' (ro)' : ''),
        );
        monitor.event(
          'high',
          'Docker exposure',
          name + ' (' + changes.length + ') ' + labels.join(', '),
        );
      }
    }
    // Keep the record for one day to prevent repeat alerts after a restart.
    for (const name of Object.keys(previous)) {
      if (Object.hasOwn(running, name)) continue;
      absent[name] ??= monitor.now;
      if (monitor.now - absent[name] > DAY) {
        delete absent[name];
        continue;
      }
      running[name] = previous[name];
      for (const k of Object.keys(known)) if (k.startsWith(name + ' ')) risks[k] = known[k];
    }
  }
  monitor.put(state.docker.absent, absent);
  monitor.put(state.docker.containers, running);
  monitor.put(state.docker.risks, risks);
}
