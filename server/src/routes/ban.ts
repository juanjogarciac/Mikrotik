import type { FastifyInstance } from 'fastify';
import { isIPv4 } from 'node:net';
import { router, attrs } from '../routeros/client.js';
import { config } from '../config.js';
import { audit } from '../audit.js';

/**
 * Bloqueo de IPs en el router: address-list "Banned" + dos reglas en /ip/firewall/raw (prerouting)
 * que descartan todo el tráfico con origen o destino en la lista. En raw se corta antes de
 * conntrack/fasttrack, así que también afecta a conexiones ya establecidas.
 */
const LIST = 'Banned';
const RULES = [
  { comment: 'mikrotik-manager: Banned (origen)', key: 'src-address-list' },
  { comment: 'mikrotik-manager: Banned (destino)', key: 'dst-address-list' },
] as const;

const bad = (msg: string, statusCode = 400) => Object.assign(new Error(msg), { statusCode });

/** Crea las reglas raw si faltan, delante de las demás (tras la regla dummy de fasttrack). */
async function ensureRules() {
  const raw = await router.run(['/ip/firewall/raw/print']);
  const missing = RULES.filter((r) => !raw.some((x) => x.comment === r.comment));
  if (!missing.length) return;
  const first = raw.find((x) => x.dynamic !== 'true' && !RULES.some((r) => r.comment === x.comment));
  for (const r of missing) {
    await router.run(['/ip/firewall/raw/add', ...attrs({
      chain: 'prerouting', action: 'drop', [r.key]: LIST, comment: r.comment,
      'place-before': first?.['.id'],
    })]);
  }
}

/** IPs que nunca se deben bloquear: router, servidor de la app y el navegador que hace la petición. */
async function protectedIps(clientIp: string) {
  const out = new Set<string>([config.router.host, clientIp]);
  const [addrs, users] = await Promise.all([
    router.run(['/ip/address/print']).catch(() => []),
    router.run(['/user/print', `?name=${config.router.user}`]).catch(() => []),
  ]);
  for (const a of addrs) if (a.address) out.add(String(a.address).split('/')[0]);
  for (const u of users) for (const a of String(u.address ?? '').split(',')) if (a.endsWith('/32')) out.add(a.split('/')[0]);
  return out;
}

const entries = () => router.run(['/ip/firewall/address-list/print', `?list=${LIST}`]);

export async function banRoutes(app: FastifyInstance) {
  const writable = () => { if (config.app.readOnly) throw bad('La app está en modo solo lectura', 403); };

  app.get('/api/banned', async () => (await entries()).map((e) => ({
    id: e['.id'], ip: e.address, comment: e.comment ?? '', created: e['creation-time'] ?? '', disabled: e.disabled === 'true',
  })));

  app.post<{ Body: { ip?: string } }>('/api/banned', async (req) => {
    writable();
    const ip = String(req.body?.ip ?? '').trim();
    if (!isIPv4(ip)) throw bad('Solo se pueden bloquear direcciones IPv4');
    if (ip === '0.0.0.0' || ip.startsWith('127.') || ip === '255.255.255.255') throw bad('Dirección no válida');
    if ((await protectedIps(req.ip.replace(/^::ffff:/, ''))).has(ip)) {
      throw bad('Esa IP es del router, del servidor de la app o de tu propio equipo: no se puede bloquear');
    }
    await ensureRules();
    if (!(await entries()).some((e) => e.address === ip)) {
      const date = new Date().toISOString().slice(0, 16).replace('T', ' ');
      await router.run(['/ip/firewall/address-list/add', ...attrs({ list: LIST, address: ip, comment: `Bloqueada desde Torch ${date}` })]);
      audit(req, 'ban', '/ip/firewall/address-list', { ip });
    }
    return { ok: true };
  });

  app.delete<{ Params: { ip: string } }>('/api/banned/:ip', async (req) => {
    writable();
    const ip = req.params.ip;
    if (!isIPv4(ip)) throw bad('IP no válida');
    for (const e of (await entries()).filter((x) => x.address === ip)) {
      await router.run(['/ip/firewall/address-list/remove', `=.id=${e['.id']}`]);
    }
    audit(req, 'unban', '/ip/firewall/address-list', { ip });
    return { ok: true };
  });
}
