import { SECOND, MIB, logError } from '../shared/common.mjs';
import http from 'node:http';
import fs from 'node:fs';

// Only this service mounts the Docker socket.
// Never forward client headers, request bodies, query strings or arbitrary Docker API paths.

const socket = '/restricted/docker.sock';
const listPath = '/v1.48/containers/json';
const inspectPath = /^\/v1\.48\/containers\/([0-9a-f]{64})\/json$/;

async function dockerGet(path) {
  const response = await new Promise((resolve, reject) => {
    http
      .get(
        {
          socketPath: '/var/run/docker.sock',
          path,
          agent: false,
          signal: AbortSignal.timeout(6 * SECOND),
        },
        resolve,
      )
      .on('error', reject);
  });
  if (response.statusCode !== 200) {
    response.destroy();
    throw Error('The Docker API request failed.');
  }
  const chunks = [];
  let bytes = 0;
  for await (const chunk of response) {
    bytes += chunk.length;
    if (bytes > 16 * MIB) throw Error('The Docker response exceeds 16 MiB.');
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString());
}

function summary(c) {
  return {
    id: c.Id,
    name: c.Names[0].slice(1),
    image: c.Image,
    imageId: c.ImageID,
    mounts: c.Mounts.filter((m) => m.Type === 'bind' || m.Source?.endsWith('docker.sock')).map(
      (m) => [m.Source, m.Destination, m.RW],
    ),
    ports: c.Ports.filter((p) => p.PublicPort && !['127.0.0.1', '::1'].includes(p.IP)).map((p) => [
      p.IP,
      p.PublicPort,
      p.Type,
      p.PrivatePort,
    ]),
  };
}

export function createProxy(get = dockerGet) {
  let running = new Set();
  const server = http.createServer({ maxHeaderSize: 4096 }, async (req, res) => {
    const match = inspectPath.exec(req.url);
    if (
      req.method !== 'GET' ||
      req.headers['transfer-encoding'] ||
      req.headers['content-length'] ||
      req.headers.upgrade ||
      (req.url !== listPath && !running.has(match?.[1]))
    ) {
      return res.writeHead(403).end();
    }
    try {
      let result;
      if (req.url === listPath) {
        result = (await get(listPath)).map(summary);
        running = new Set(result.map((c) => c.id));
      } else {
        const data = await get('/v1.48/containers/' + match[1] + '/json');
        const privileged = data.HostConfig.Privileged;
        if (typeof privileged !== 'boolean') throw Error();
        result = { privileged };
      }
      res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(result));
    } catch (err) {
      logError('Docker API', err);
      res.writeHead(502).end();
    }
  });
  server.maxConnections = 8;
  server.maxRequestsPerSocket = 100;
  return server;
}

if (import.meta.main) {
  process.umask(0o007);
  fs.rmSync(socket, { force: true });
  createProxy().listen(socket);
}
