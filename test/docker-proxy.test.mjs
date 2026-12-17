import test from 'node:test';
import assert from 'node:assert/strict';
import { request } from 'node:http';
import { createProxy } from '../app/services/docker-proxy.mjs';

test('only inventory GETs reach Docker and responses omit sensitive fields', async (t) => {
  const id = 'a'.repeat(64);
  const list = '/v1.48/containers/json';
  const inspect = '/v1.48/containers/' + id + '/json';
  const calls = [];
  const server = createProxy(async (path) => {
    calls.push(path);
    if (path === list)
      return [
        {
          Id: id,
          Names: ['/demo'],
          Image: 'sample:1',
          ImageID: 'sha256:abc',
          Command: 'secret',
          Labels: { private: 'secret' },
          Ports: [],
          Mounts: [],
        },
      ];
    return { HostConfig: { Privileged: false }, Config: { Env: ['SECRET=secret'] } };
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const send = (path, method = 'GET', headers = {}) =>
    new Promise((resolve, reject) => {
      request({ host: '127.0.0.1', port: server.address().port, path, method, headers }, (res) => {
        let body = '';
        res.on('data', (chunk) => (body += chunk));
        res.on('end', () => resolve({ status: res.statusCode, body }));
      })
        .on('error', reject)
        .end();
    });
  assert.equal((await send(inspect)).status, 403);
  const result = await send(list);
  assert.deepEqual(JSON.parse(result.body), [
    { id, name: 'demo', image: 'sample:1', imageId: 'sha256:abc', ports: [], mounts: [] },
  ]);
  assert.deepEqual(JSON.parse((await send(inspect)).body), { privileged: false });
  for (const method of ['POST', 'PUT', 'DELETE', 'PATCH', 'HEAD'])
    assert.equal((await send(list, method)).status, 403);
  for (const path of [
    '/version',
    '/v1.48/images/json',
    list + '?all=1',
    inspect + '/logs',
    inspect.replace(id, 'b'.repeat(64)),
  ])
    assert.equal((await send(path)).status, 403);
  assert.equal((await send(list, 'GET', { 'content-length': '0' })).status, 403);
  assert.deepEqual(calls, [list, inspect]);
});
