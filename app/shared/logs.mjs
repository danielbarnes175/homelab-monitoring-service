import fs from 'node:fs';
import { gunzipSync } from 'node:zlib';
import { MIB } from './common.mjs';

const LOG_LIMIT = 32 * MIB;
export function rotatedLogs(names, matches) {
  return names.filter((name) => matches(name.replace(/\.\d+(?:\.gz)?$/, '')));
}

// Decode one line at a time so large logs do not allocate an array of strings.
function* lines(bytes) {
  for (let start = 0; start < bytes.length;) {
    const end = bytes.indexOf(10, start);
    yield bytes.toString('utf8', start, end < 0 ? bytes.length : end);
    if (end < 0) break;
    start = end + 1;
  }
}

export function readLog(path, parse) {
  const { O_RDONLY, O_NOFOLLOW, O_NONBLOCK } = fs.constants;
  const fd = fs.openSync(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.size > LOG_LIMIT) throw Error('Unavailable log');
    const raw = Buffer.alloc(stat.size);
    let offset = 0;
    while (offset < raw.length) {
      const n = fs.readSync(fd, raw, offset, raw.length - offset, null);
      if (!n) throw Error('Log truncated during read');
      offset += n;
    }
    const bytes = path.endsWith('.gz') ? gunzipSync(raw, { maxOutputLength: LOG_LIMIT }) : raw;
    return parse(lines(bytes));
  } finally {
    fs.closeSync(fd);
  }
}
