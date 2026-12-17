import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadConfig, readWebhook } from '../app/config.mjs';

test('the example config resolves one account for sudo checks and SSH file monitoring', () => {
  const config = loadConfig('config.example.json', 'demo-user');
  assert.deepEqual(config.admins, ['demo-user']);
  assert.ok(config.watch.includes('/home/demo-user/.ssh/authorized_keys'));
  assert.ok(config.sshPaths.every((path) => config.watch.includes(path)));
  assert.throws(() => loadConfig('config.example.json', '../escape'), /HOST_USER/);
});
test('webhook is optional and read only from the private file', (t) => {
  assert.equal(readWebhook('.env.example'), '');
  const dir = mkdtempSync(join(tmpdir(), 'webhook-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, '.env');
  writeFileSync(
    file,
    'DISCORD_WEBHOOK="https://discord.com/api/webhooks/123/fake"\nMONITOR_TEST_PRIVATE=value\n',
  );
  assert.equal(readWebhook(file), 'https://discord.com/api/webhooks/123/fake');
  assert.equal(process.env.MONITOR_TEST_PRIVATE, undefined);
  writeFileSync(file, 'HOST_USER=demo\n');
  assert.throws(() => readWebhook(file), /Missing Discord/);
});
