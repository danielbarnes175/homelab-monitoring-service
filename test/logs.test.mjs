import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { gzipSync } from 'node:zlib';
import { readLog, rotatedLogs } from '../app/shared/logs.mjs';
import { MIB } from '../app/shared/common.mjs';

test('only numbered rotations of a selected log are included', () => {
  assert.deepEqual(
    rotatedLogs(
      ['auth.log', 'auth.log.1', 'auth.log.2.gz', 'auth.log.bak', 'auth.log.3.gz.1', 'other.log'],
      (name) => name === 'auth.log',
    ),
    ['auth.log', 'auth.log.1', 'auth.log.2.gz'],
  );
});
test('reader follows rotation and rejects symlinks and oversized logs', (t) => {
  const dir = fs.mkdtempSync(join(tmpdir(), 'log-reader-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, 'test.log');
  const read = () => readLog(path, (lines) => [...lines]);
  fs.writeFileSync(path, 'first');
  assert.deepEqual(read(), ['first']);
  fs.renameSync(path, path + '.1');
  fs.writeFileSync(path, 'other');
  assert.deepEqual(read(), ['other']);
  fs.truncateSync(path, 33 * MIB);
  assert.throws(read);
  fs.unlinkSync(path);
  fs.symlinkSync(path + '.1', path);
  assert.throws(read, { code: 'ELOOP' });
  fs.writeFileSync(path + '.2.gz', gzipSync(Buffer.alloc(33 * MIB)));
  assert.throws(() => readLog(path + '.2.gz', (lines) => lines), { code: 'ERR_BUFFER_TOO_LARGE' });
});
