import type { FastifyInstance } from 'fastify';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { config } from '../config.js';
import { audit } from '../audit.js';

/** Alias de interfaces: solo se guardan en la app (DATA_DIR/aliases.json), no se toca el router. */
const file = () => join(config.dataDir, 'aliases.json');
let aliases: Record<string, string> = {};

const NAME = /^[\w.\-@ ]{1,32}$/;

export async function aliasRoutes(app: FastifyInstance) {
  try { aliases = JSON.parse(await readFile(file(), 'utf8')); } catch { aliases = {}; }

  app.get('/api/aliases', async () => aliases);

  app.put<{ Body: { name?: string; alias?: string } }>('/api/aliases', async (req) => {
    const name = String(req.body?.name ?? '');
    const alias = String(req.body?.alias ?? '').trim().slice(0, 40);
    if (!NAME.test(name)) throw Object.assign(new Error('Interfaz inválida'), { statusCode: 400 });
    if (alias) aliases[name] = alias; else delete aliases[name];
    await mkdir(config.dataDir, { recursive: true });
    await writeFile(file(), JSON.stringify(aliases, null, 2));
    audit(req, 'alias', '/interface', { name, alias });
    return aliases;
  });
}
