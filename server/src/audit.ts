import { appendFile, mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import type { FastifyRequest } from 'fastify';
import { config } from './config.js';

const SECRET = /pass|secret|key/i;

export function audit(req: FastifyRequest, action: string, path: string, data?: unknown) {
  const clean = data && typeof data === 'object'
    ? Object.fromEntries(Object.entries(data).map(([k, v]) => [k, SECRET.test(k) ? '***' : v]))
    : data;
  const line = JSON.stringify({ ts: new Date().toISOString(), ip: req.ip, user: (req as any).sessionUser, action, path, data: clean }) + '\n';
  mkdir(config.dataDir, { recursive: true })
    .then(() => appendFile(join(config.dataDir, 'audit.log'), line))
    .catch((e) => console.error('audit error', e));
  req.log.info({ audit: true, action, path }, 'cambio en router');
}
