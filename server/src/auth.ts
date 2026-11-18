import { randomBytes, timingSafeEqual } from 'node:crypto';
import bcrypt from 'bcryptjs';
import type { FastifyInstance } from 'fastify';
import { config } from './config.js';

const sessions = new Map<string, { user: string; exp: number }>();
const failures = new Map<string, { n: number; until: number }>();
const COOKIE = 'sid';

let passHash = '';
export function initAuth() {
  // Si APP_PASS ya es un hash bcrypt, se usa tal cual; si no, se hashea al arrancar
  passHash = config.app.pass.startsWith('$2') ? config.app.pass : bcrypt.hashSync(config.app.pass, 12);
}

const safeEq = (a: string, b: string) => {
  const A = Buffer.from(a), B = Buffer.from(b);
  return A.length === B.length && timingSafeEqual(A, B);
};

export function sessionOf(cookie?: string) {
  if (!cookie) return undefined;
  const s = sessions.get(cookie);
  if (!s || s.exp < Date.now()) { sessions.delete(cookie); return undefined; }
  return s;
}

export async function authRoutes(app: FastifyInstance) {
  app.addHook('onRequest', async (req, reply) => {
    const url = req.url.split('?')[0];
    if (!url.startsWith('/api/') || url === '/api/login') return;
    const s = sessionOf(req.cookies[COOKIE]);
    if (!s) return reply.code(401).send({ error: 'No autenticado' });
    (req as any).sessionUser = s.user;
    // Defensa CSRF extra: las mutaciones deben llevar cabecera propia (no la puede enviar un <form> externo)
    if (!['GET', 'HEAD', 'OPTIONS'].includes(req.method) && req.headers['x-requested-with'] !== 'mikrotik-app') {
      return reply.code(403).send({ error: 'CSRF' });
    }
  });

  app.post<{ Body: { user: string; password: string } }>('/api/login', async (req, reply) => {
    const key = req.ip;
    const f = failures.get(key);
    if (f && f.until > Date.now()) return reply.code(429).send({ error: 'Demasiados intentos, espera unos minutos' });

    const { user = '', password = '' } = req.body ?? {};
    const ok = safeEq(user, config.app.user) && (await bcrypt.compare(password, passHash));
    if (!ok) {
      const n = (f?.n ?? 0) + 1;
      failures.set(key, { n, until: n >= 5 ? Date.now() + 5 * 60_000 : 0 });
      await new Promise((r) => setTimeout(r, 500));
      return reply.code(401).send({ error: 'Credenciales incorrectas' });
    }
    failures.delete(key);
    const sid = randomBytes(32).toString('hex');
    sessions.set(sid, { user, exp: Date.now() + config.app.sessionHours * 3600_000 });
    reply.setCookie(COOKIE, sid, {
      httpOnly: true, sameSite: 'strict', secure: config.app.cookieSecure, path: '/', maxAge: config.app.sessionHours * 3600,
    });
    return { ok: true, user, readOnly: config.app.readOnly };
  });

  app.post('/api/logout', async (req, reply) => {
    const sid = req.cookies[COOKIE];
    if (sid) sessions.delete(sid);
    reply.clearCookie(COOKIE, { path: '/' });
    return { ok: true };
  });

  app.get('/api/me', async (req) => ({ user: (req as any).sessionUser, readOnly: config.app.readOnly }));
}

// Sin esto Fastify encapsula el hook y NO protege las rutas de los demás plugins
(authRoutes as any)[Symbol.for('skip-override')] = true;
