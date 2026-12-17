import { SECOND, logError } from '../shared/common.mjs';
import http from 'node:http';
import fs from 'node:fs';
import { setTimeout as sleep } from 'node:timers/promises';

function list(path = '/v1.48/containers/json') {
  return new Promise((resolve, reject) => {
    const request = http.get({ socketPath: '/restricted/docker.sock', path }, (res) => {
      let data = '';
      res.on('data', (chunk) => (data += chunk));
      res.on('end', () => {
        try {
          if (res.statusCode !== 200) throw Error();
          resolve(JSON.parse(data));
        } catch {
          reject(Error('The proxy did not return valid inventory data.'));
        }
      });
    });
    request.setTimeout(8 * SECOND, () => request.destroy(Error('The proxy request timed out.')));
    request.on('error', reject);
  });
}

const privileges = new Map();
for (;;) {
  try {
    const containers = await list();
    for (const c of containers) {
      if (!/^[a-f0-9]{64}$/.test(c.id)) throw Error();
      if (!privileges.has(c.id))
        privileges.set(c.id, (await list('/v1.48/containers/' + c.id + '/json')).privileged);
      c.privileged = privileges.get(c.id);
    }
    for (const key of privileges.keys())
      if (!containers.some((c) => c.id === key)) privileges.delete(key);
    fs.writeFileSync('/inventory/tmp', JSON.stringify({ time: Date.now(), containers }));
    fs.renameSync('/inventory/tmp', '/inventory/current');
  } catch (err) {
    logError('Docker inventory', err);
  }
  await sleep(15 * SECOND);
}
