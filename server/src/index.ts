import Fastify from 'fastify';
import cookie from '@fastify/cookie';
import websocket from '@fastify/websocket';
import fastifyStatic from '@fastify/static';
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { config, assertConfig } from './config.js';
import { authRoutes, initAuth } from './auth.js';
import { resourceRoutes } from './routes/resources.js';
import { systemRoutes } from './routes/system.js';
import { wsRoutes } from './routes/ws.js';
import { captureRoutes } from './routes/capture.js';
import { lookupRoutes } from './routes/lookup.js';
import { aliasRoutes } from './routes/aliases.js';
import { ipListRoutes } from './routes/iplists.js';
import { portScanRoutes } from './routes/portscan.js';
import { banRoutes } from './routes/ban.js';
import { dropRoutes } from './routes/drops.js';
import { investigateRoutes } from './routes/investigate.js';
import { analysisRoutes } from './routes/analysis.js';
import { router } from './routeros/client.js';

assertConfig();
initAuth();

const app = Fastify({ logger: { level: 'info', redact: ['req.headers.cookie'] }, trustProxy: true });

await app.register(cookie);
await app.register(websocket);

// Cabeceras de seguridad
app.addHook('onSend', async (_req, reply) => {
  reply.header('X-Content-Type-Options', 'nosniff');
  reply.header('X-Frame-Options', 'DENY');
  reply.header('Referrer-Policy', 'no-referrer');
  reply.header('Content-Security-Policy', "default-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:; img-src 'self' data:");
});

// Errores del router (trap) -> mensaje legible, sin stack
app.setErrorHandler((err: any, _req, reply) => {
  const code = err.statusCode ?? (err.errno || /not (permitted|allowed)|no such|invalid|failure|already|cannot|expected/i.test(err.message) ? 400 : 502);
  reply.code(typeof code === 'number' ? code : 400).send({ error: err.message || 'Error' });
});

await app.register(authRoutes);
await app.register(systemRoutes);
await app.register(resourceRoutes);
await app.register(wsRoutes);
await app.register(captureRoutes);
await app.register(lookupRoutes);
await app.register(aliasRoutes);
await app.register(ipListRoutes);
await app.register(portScanRoutes);
await app.register(banRoutes);
await app.register(dropRoutes);
await app.register(investigateRoutes);
await app.register(analysisRoutes);

const webDir = resolve(process.env.WEB_DIR ?? '../web/dist');
if (existsSync(webDir)) {
  await app.register(fastifyStatic, { root: webDir });
  app.setNotFoundHandler((req, reply) => {
    if (req.url.startsWith('/api/')) return reply.code(404).send({ error: 'No encontrado' });
    return reply.sendFile('index.html');
  });
}

router.get().then(() => app.log.info('Conectado al router'), (e) => app.log.error(`Router no accesible: ${e.message}`));
await app.listen({ port: config.port, host: '0.0.0.0' });
