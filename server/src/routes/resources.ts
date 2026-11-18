import type { FastifyInstance } from 'fastify';
import { router, attrs } from '../routeros/client.js';
import { config } from '../config.js';
import { audit } from '../audit.js';

/**
 * Menús de RouterOS expuestos. Lista blanca: nada fuera de aquí es accesible.
 * ro = solo lectura (+ remove si se indica); order = admite mover (reglas ordenadas).
 * No se incluye /user, /system/reboot, /system/script, /file, etc. a propósito.
 */
interface Res { path: string; ro?: boolean; remove?: boolean; order?: boolean; toggle?: boolean; hide?: string[] }

export const RESOURCES: Record<string, Res> = {
  interfaces:       { path: '/interface', toggle: true, ro: true },
  vlan:             { path: '/interface/vlan', toggle: true },
  bridge:           { path: '/interface/bridge', toggle: true },
  'bridge-port':    { path: '/interface/bridge/port', toggle: true },
  'bridge-vlan':    { path: '/interface/bridge/vlan', toggle: true },
  wifi:             { path: '/interface/wifi', toggle: true },
  'wifi-clients':   { path: '/interface/wifi/registration-table', ro: true },
  'ip-address':     { path: '/ip/address', toggle: true },
  routes:           { path: '/ip/route', toggle: true },
  'dhcp-server':    { path: '/ip/dhcp-server', toggle: true },
  'dhcp-network':   { path: '/ip/dhcp-server/network' },
  'dhcp-pool':      { path: '/ip/pool' },
  'dhcp-lease':     { path: '/ip/dhcp-server/lease', toggle: true },
  'dns-static':     { path: '/ip/dns/static', toggle: true },
  'fw-filter':      { path: '/ip/firewall/filter', toggle: true, order: true },
  'fw-nat':         { path: '/ip/firewall/nat', toggle: true, order: true },
  'fw-mangle':      { path: '/ip/firewall/mangle', toggle: true, order: true },
  'fw-raw':         { path: '/ip/firewall/raw', toggle: true, order: true },
  'address-list':   { path: '/ip/firewall/address-list', toggle: true },
  connections:      { path: '/ip/firewall/connection', ro: true, remove: true },
  'ppp-secret':     { path: '/ppp/secret', toggle: true, hide: ['password'] },
  'ppp-active':     { path: '/ppp/active', ro: true, remove: true },
  'ppp-profile':    { path: '/ppp/profile' },
  log:              { path: '/log', ro: true },
};

// Campos que nunca se devuelven al navegador
const SECRET_FIELDS = new Set(['password', 'private-key', 'passphrase', 'pre-shared-key', 'secret']);

const ID = /^\*[0-9A-Fa-f]+$/;
const sanitize = (rows: any[]) =>
  rows.map((r) => Object.fromEntries(Object.entries(r).filter(([k]) => !SECRET_FIELDS.has(k))));

export async function resourceRoutes(app: FastifyInstance) {
  const def = (key: string): Res => {
    const d = RESOURCES[key];
    if (!d) throw Object.assign(new Error('Recurso desconocido'), { statusCode: 404 });
    return d;
  };
  const canWrite = (d: Res, op: 'write' | 'remove' | 'toggle') => {
    if (config.app.readOnly) throw Object.assign(new Error('La app está en modo solo lectura'), { statusCode: 403 });
    if (op === 'remove' ? !(d.remove || !d.ro) : d.ro) {
      throw Object.assign(new Error('Operación no permitida en este recurso'), { statusCode: 405 });
    }
    if (op === 'toggle' && !d.toggle) throw Object.assign(new Error('Operación no permitida'), { statusCode: 405 });
  };
  const idOf = (id: string) => {
    if (!ID.test(id)) throw Object.assign(new Error('ID inválido'), { statusCode: 400 });
    return id;
  };

  // Listar (con filtros ?campo=valor y ?limit=)
  app.get<{ Params: { key: string }; Querystring: Record<string, string> }>('/api/r/:key', async (req) => {
    const d = def(req.params.key);
    const { limit, ...filters } = req.query;
    const q = attrs(filters, '?');
    const rows = await router.run([`${d.path}/print`, ...q]);
    const out = sanitize(rows);
    const n = Number(limit);
    return n > 0 ? out.slice(-n) : out;
  });

  app.post<{ Params: { key: string }; Body: Record<string, unknown> }>('/api/r/:key', async (req) => {
    const d = def(req.params.key);
    canWrite(d, 'write');
    const res = await router.run([`${d.path}/add`, ...attrs(req.body ?? {})]);
    audit(req, 'add', d.path, req.body);
    return res;
  });

  app.patch<{ Params: { key: string; id: string }; Body: Record<string, unknown> }>('/api/r/:key/:id', async (req) => {
    const d = def(req.params.key);
    canWrite(d, 'write');
    const body = { ...(req.body ?? {}), '.id': idOf(req.params.id) };
    await router.run([`${d.path}/set`, ...attrs(body)]);
    audit(req, 'set', d.path, body);
    return { ok: true };
  });

  app.delete<{ Params: { key: string; id: string } }>('/api/r/:key/:id', async (req) => {
    const d = def(req.params.key);
    canWrite(d, 'remove');
    await router.run([`${d.path}/remove`, `=.id=${idOf(req.params.id)}`]);
    audit(req, 'remove', d.path, { id: req.params.id });
    return { ok: true };
  });

  app.post<{ Params: { key: string; id: string; action: string } }>('/api/r/:key/:id/:action', async (req) => {
    const d = def(req.params.key);
    const { action, id } = req.params;
    if (action !== 'enable' && action !== 'disable') {
      throw Object.assign(new Error('Acción desconocida'), { statusCode: 400 });
    }
    canWrite(d, 'toggle');
    await router.run([`${d.path}/${action}`, `=.id=${idOf(id)}`]);
    audit(req, action, d.path, { id });
    return { ok: true };
  });

  // Mover regla: POST /api/r/fw-filter/:id/move { destination: '*A' }
  app.post<{ Params: { key: string; id: string }; Body: { destination: string } }>('/api/r/:key/:id/move', async (req) => {
    const d = def(req.params.key);
    if (!d.order) throw Object.assign(new Error('Este recurso no es ordenable'), { statusCode: 405 });
    canWrite(d, 'write');
    const dest = idOf(req.body?.destination ?? '');
    await router.run([`${d.path}/move`, `=numbers=${idOf(req.params.id)}`, `=destination=${dest}`]);
    audit(req, 'move', d.path, { id: req.params.id, destination: dest });
    return { ok: true };
  });
}
