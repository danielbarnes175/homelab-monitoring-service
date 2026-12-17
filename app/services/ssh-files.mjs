import fs from 'node:fs';
import { setTimeout as sleep } from 'node:timers/promises';
import { SECOND } from '../shared/common.mjs';
import { inspectSSH, sshPathsFor } from '../shared/fingerprints.mjs';

if (import.meta.main) {
  process.umask(0o077);
  const paths = sshPathsFor(process.env.HOST_USER);
  for (;;) {
    fs.writeFileSync('/checks/new', JSON.stringify(inspectSSH(paths)));
    fs.renameSync('/checks/new', '/checks/current');
    await sleep(15 * SECOND);
  }
}
