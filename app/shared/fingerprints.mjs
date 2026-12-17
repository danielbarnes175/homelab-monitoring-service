import fs from 'node:fs';
import { createHash } from 'node:crypto';
import { MIB } from '../shared/common.mjs';

export function sshPathsFor(user) {
  if (typeof user !== 'string' || !/^[a-zA-Z_][a-zA-Z0-9_.-]*$/.test(user))
    throw Error('Invalid HOST_USER');
  return [
    '/etc/ssh/sshd_config',
    '/root/.ssh/authorized_keys',
    `/home/${user}/.ssh/authorized_keys`,
  ];
}

export function fingerprint(file) {
  const fd = fs.openSync(
    file,
    fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK,
  );
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile() || !st.nlink || st.size > 16 * MIB) throw Error('Unavailable file');
    const bytes = Buffer.alloc(st.size);
    if (fs.readSync(fd, bytes) !== st.size) throw Error('Incomplete read');
    return [
      st.uid,
      st.gid,
      st.mode,
      st.size,
      st.mtimeMs,
      st.nlink,
      createHash('sha256').update(bytes).digest('hex'),
    ];
  } finally {
    fs.closeSync(fd);
  }
}

export function inspectSSH(sshPaths, root = '/host') {
  const hashes = {},
    denied = [];
  for (const path of sshPaths) {
    try {
      hashes[path] = fingerprint(root + path);
    } catch {
      denied.push(path);
    }
  }
  return { time: Date.now(), hashes, denied };
}
