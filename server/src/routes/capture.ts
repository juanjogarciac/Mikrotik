import type { FastifyInstance } from 'fastify';
import type { RStream } from 'node-routeros';
import { mkdir, readdir, readFile, unlink, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { router } from '../routeros/client.js';
import { config } from '../config.js';
import { audit } from '../audit.js';

/**
 * Captura y clasificación de paquetes por regla de firewall (SOLO LECTURA: no se toca ninguna regla).
 *
 * Cómo funciona:
 *  1. /tool/sniffer/quick transmite los paquetes que ve el router (no modifica configuración).
 *  2. Cada segundo se leen los contadores de las reglas de filter/nat/mangle/raw: las que han subido
 *     "se han ejecutado" en ese intervalo.
 *  3. Los paquetes del intervalo se comparan con los criterios de esas reglas (protocolo, IPs, listas,
 *     puertos, interfaz) y se guardan clasificados por regla.
 * La atribución es aproximada: el sniffer no sabe qué regla tocó cada paquete. Las reglas con criterios que
 * no se pueden evaluar desde fuera (connection-state, marks, tcp-flags…) se marcan como "parcial".
 */

const TABLES: Record<string, string> = {
  'fw-filter': '/ip/firewall/filter',
  'fw-nat': '/ip/firewall/nat',
  'fw-mangle': '/ip/firewall/mangle',
  'fw-raw': '/ip/firewall/raw',
};

const MAX_PER_RULE = 500;
const MAX_DURATION_MS = 15 * 60_000;
const MAX_SAVED = 20;
const MAX_PENDING = 5000;
const MAX_ALL = 20000; // muestra de todos los paquetes (clasificados o no) para el análisis

interface Pkt { t: number; iface: string; dir: string; src: string; sport?: number; dst: string; dport?: number; proto: string; size: number; smac?: string; dmac?: string }
interface Parsed extends Pkt { s: number; d: number }
interface Rule {
  key: string; table: string; id: string; chain: string; action: string; comment: string; summary: string;
  partial: boolean; dir: 'rx' | 'tx' | 'any'; test: (p: Parsed) => boolean;
}
interface Capture {
  id: string; startedAt: number; endedAt?: number; iface?: string; running: boolean;
  rules: Map<string, Rule>; stats: Record<string, { hits: number; matched: number }>;
  packets: Map<string, Pkt[]>; all: Pkt[]; seen: number; ignored: number; buf: Parsed[]; last: Map<string, number>;
  stream?: RStream; timer?: NodeJS.Timeout; killer?: NodeJS.Timeout; error?: string; rawSample?: unknown; ticking?: boolean;
}

// ---------- parsing de criterios ----------
const ipNum = (s: string): number | null => {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s.trim());
  if (!m) return null;
  const p = m.slice(1).map(Number);
  if (p.some((x) => x > 255)) return null;
  return ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0;
};

type Range = [number, number];
/** "1.2.3.4", "1.2.3.0/24", "1.2.3.4-1.2.3.9" -> [lo, hi] ; null si no es IPv4 */
function ipRange(spec: string): Range | null {
  spec = spec.trim();
  if (spec.includes('/')) {
    const [a, m] = spec.split('/');
    const n = ipNum(a); const bits = Number(m);
    if (n === null || !(bits >= 0 && bits <= 32)) return null;
    const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
    const lo = (n & mask) >>> 0;
    return [lo, (lo | (~mask >>> 0)) >>> 0];
  }
  if (spec.includes('-')) {
    const [a, b] = spec.split('-');
    const x = ipNum(a), y = ipNum(b);
    return x === null || y === null ? null : [x, y];
  }
  const n = ipNum(spec);
  return n === null ? null : [n, n];
}

function mergeRanges(rs: Range[]): Range[] {
  rs.sort((a, b) => a[0] - b[0]);
  const out: Range[] = [];
  for (const r of rs) {
    const l = out[out.length - 1];
    if (l && r[0] <= l[1] + 1) l[1] = Math.max(l[1], r[1]); else out.push([r[0], r[1]]);
  }
  return out;
}
const inRanges = (rs: Range[], n: number) => {
  let lo = 0, hi = rs.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (n < rs[mid][0]) hi = mid - 1; else if (n > rs[mid][1]) lo = mid + 1; else return true;
  }
  return false;
};

const neg = (v: string): [boolean, string] => (v.startsWith('!') ? [true, v.slice(1)] : [false, v]);

/** Criterio de direcciones (lista separada por comas, admite "!"). null si no se puede evaluar. */
function addrTest(spec: string): ((n: number) => boolean) | null {
  const [n, body] = neg(spec);
  const rs: Range[] = [];
  for (const part of body.split(',')) { const r = ipRange(part); if (!r) return null; rs.push(r); }
  const merged = mergeRanges(rs);
  return (x) => inRanges(merged, x) !== n;
}

function portTest(spec: string): ((p?: number) => boolean) | null {
  const [n, body] = neg(spec);
  const rs: Range[] = [];
  for (const part of body.split(',')) {
    const m = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(part.trim());
    if (!m) return null;
    rs.push([Number(m[1]), Number(m[2] ?? m[1])]);
  }
  return (p) => p !== undefined && rs.some(([a, b]) => p >= a && p <= b) !== n;
}

const PROTO_NUM: Record<string, string> = { '1': 'icmp', '6': 'tcp', '17': 'udp', '47': 'gre', '50': 'ipsec-esp', '51': 'ipsec-ah', '89': 'ospf' };
const protoTest = (spec: string) => {
  const [n, body] = neg(spec);
  const want = PROTO_NUM[body] ?? body.toLowerCase();
  return (p: string) => (p === want) !== n;
};

// Claves que no son criterios de coincidencia (o los gestionamos explícitamente)
const HANDLED = new Set(['protocol', 'src-address', 'dst-address', 'src-address-list', 'dst-address-list', 'src-port', 'dst-port', 'port', 'in-interface', 'out-interface', 'src-mac-address']);
const NON_CRITERIA = new Set([
  '.id', 'chain', 'action', 'comment', 'disabled', 'dynamic', 'invalid', 'bytes', 'packets', 'log', 'log-prefix', 'place-before',
  'to-addresses', 'to-ports', 'new-connection-mark', 'new-packet-mark', 'new-routing-mark', 'new-dscp', 'new-ttl', 'new-mss', 'passthrough',
  'jump-target', 'reject-with', 'address-list', 'address-list-timeout', 'new-priority', 'sniff-target', 'sniff-target-port', 'sniff-id', 'tarpit-timeout',
  'src-address-list-timeout', '.nextid',
]);

function buildRule(table: string, r: any, lists: Map<string, Range[]>): Rule {
  const tests: ((p: Parsed) => boolean)[] = [];
  let partial = false;
  const chain = String(r.chain ?? '');
  const dir: Rule['dir'] = ['output', 'postrouting', 'srcnat'].includes(chain) ? 'tx' : 'rx';

  if (r.protocol) { const t = protoTest(String(r.protocol)); tests.push((p) => t(p.proto)); }
  if (r['src-address']) { const t = addrTest(r['src-address']); t ? tests.push((p) => t(p.s)) : (partial = true); }
  if (r['dst-address']) { const t = addrTest(r['dst-address']); t ? tests.push((p) => t(p.d)) : (partial = true); }
  for (const [k, field] of [['src-address-list', 's'], ['dst-address-list', 'd']] as const) {
    if (!r[k]) continue;
    const [n, name] = neg(String(r[k]));
    const rs = lists.get(name);
    if (!rs) { partial = true; continue; }
    tests.push((p) => inRanges(rs, p[field]) !== n);
  }
  if (r['src-port']) { const t = portTest(r['src-port']); t ? tests.push((p) => t(p.sport)) : (partial = true); }
  if (r['dst-port']) { const t = portTest(r['dst-port']); t ? tests.push((p) => t(p.dport)) : (partial = true); }
  if (r.port) { const t = portTest(r.port); t ? tests.push((p) => t(p.sport) || t(p.dport)) : (partial = true); }
  if (r['in-interface'] && dir === 'rx') { const [n, v] = neg(r['in-interface']); tests.push((p) => (p.iface === v) !== n); }
  if (r['out-interface'] && dir === 'tx') { const [n, v] = neg(r['out-interface']); tests.push((p) => (p.iface === v) !== n); }
  else if (r['out-interface']) partial = true; // en forward no vemos la interfaz de salida en el mismo paquete
  if (r['src-mac-address']) { const [n, v] = neg(String(r['src-mac-address']).toUpperCase()); tests.push((p) => (p.smac?.toUpperCase() === v) !== n); }

  for (const k of Object.keys(r)) if (!HANDLED.has(k) && !NON_CRITERIA.has(k)) partial = true;

  const bits = ['protocol', 'src-address', 'src-address-list', 'src-port', 'dst-address', 'dst-address-list', 'dst-port', 'in-interface', 'out-interface', 'connection-state']
    .filter((k) => r[k]).map((k) => `${k}=${r[k]}`);
  return {
    key: `${table}:${r['.id']}`, table, id: r['.id'], chain, action: String(r.action ?? ''), comment: String(r.comment ?? ''),
    summary: bits.join(' '), partial, dir,
    test: (p) => tests.every((t) => t(p)),
  };
}

// ---------- paquete del sniffer ----------
function endpoint(v: unknown, portField?: unknown): { ip?: string; num?: number; port?: number } {
  if (typeof v !== 'string') return {};
  const m = /^(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?$/.exec(v);
  if (!m) return {};
  const num = ipNum(m[1]);
  if (num === null) return {};
  const port = m[2] ? Number(m[2]) : portField !== undefined && portField !== '' ? Number(portField) : undefined;
  return { ip: m[1], num, port: Number.isFinite(port) ? port : undefined };
}

function parsePacket(d: any): Parsed | null {
  const s = endpoint(d['src-address'], d['src-port']);
  const dd = endpoint(d['dst-address'], d['dst-port']);
  if (!s.ip || !dd.ip) return null;
  const proto = String(d['ip-protocol'] ?? d.protocol ?? '').split(':').pop()!.toLowerCase();
  return {
    t: Date.now(), iface: String(d.interface ?? ''), dir: d.dir === '<-' ? 'rx' : d.dir === '->' ? 'tx' : String(d.direction ?? '').toLowerCase(),
    src: s.ip, sport: s.port, dst: dd.ip, dport: dd.port, proto, size: Number(d.size ?? 0),
    smac: d['src-mac'] ?? d['src-mac-address'], dmac: d['dst-mac'] ?? d['dst-mac-address'], s: s.num!, d: dd.num!,
  };
}

// ---------- estado ----------
let current: Capture | null = null;
const dir = () => join(config.dataDir, 'captures');
const ID = /^[\w-]{1,40}$/;

async function loadRules(): Promise<Map<string, Rule>> {
  const raw = await Promise.all(Object.entries(TABLES).map(async ([t, p]) => [t, await router.run([`${p}/print`])] as const));
  const wanted = new Set<string>();
  for (const [, rows] of raw) for (const r of rows) for (const k of ['src-address-list', 'dst-address-list'])
    if (r[k] && r.disabled !== 'true') wanted.add(neg(String(r[k]))[1]);
  const lists = new Map<string, Range[]>();
  for (const name of wanted) {
    try {
      const rows = await router.run(['/ip/firewall/address-list/print', '=.proplist=address,disabled', `?list=${name}`]);
      const rs: Range[] = [];
      for (const e of rows) if (e.disabled !== 'true') { const r = ipRange(String(e.address)); if (r) rs.push(r); }
      lists.set(name, mergeRanges(rs));
    } catch { /* lista no legible: las reglas que la usan quedan como parciales */ }
  }
  const rules = new Map<string, Rule>();
  for (const [t, rows] of raw) for (const r of rows) {
    if (!r['.id']) continue;
    const rule = buildRule(t, r, lists);
    rules.set(rule.key, rule);
  }
  return rules;
}

async function counters(): Promise<Map<string, number>> {
  const out = new Map<string, number>();
  await Promise.all(Object.entries(TABLES).map(async ([t, p]) => {
    const rows = await router.run([`${p}/print`, '=.proplist=.id,packets']);
    for (const r of rows) out.set(`${t}:${r['.id']}`, Number(r.packets ?? 0));
  }));
  return out;
}

async function tick(c: Capture) {
  if (c.ticking) return;
  c.ticking = true;
  try {
    const now = await counters();
    const hot: Rule[] = [];
    for (const [key, n] of now) {
      const prev = c.last.get(key);
      c.last.set(key, n);
      const rule = c.rules.get(key);
      if (prev === undefined || n <= prev || !rule) continue;
      (c.stats[key] ??= { hits: 0, matched: 0 }).hits += n - prev;
      hot.push(rule);
    }
    const buf = c.buf.splice(0);
    for (const p of buf) {
      if (c.all.length < MAX_ALL) { const { s: _s, d: _d, ...pkt } = p; c.all.push(pkt); }
      for (const rule of hot) {
        if (rule.dir !== 'any' && p.dir && p.dir !== rule.dir) continue;
        if (!rule.test(p)) continue;
        let arr = c.packets.get(rule.key);
        if (!arr) c.packets.set(rule.key, (arr = []));
        const { s: _s, d: _d, ...pkt } = p;
        arr.push(pkt);
        if (arr.length > MAX_PER_RULE * 1.2) arr.splice(0, arr.length - MAX_PER_RULE);
        c.stats[rule.key].matched++;
      }
    }
  } catch (e: any) {
    c.error = c.error ?? `contadores: ${e?.message ?? e}`;
  } finally { c.ticking = false; }
}

const summary = (c: Capture) => ({
  id: c.id, startedAt: c.startedAt, endedAt: c.endedAt, running: c.running, iface: c.iface,
  seen: c.seen, ignored: c.ignored, error: c.error,
  rulesHit: Object.keys(c.stats).length,
  classified: [...c.packets.values()].reduce((a, b) => a + b.length, 0),
});

async function persist(c: Capture) {
  await mkdir(dir(), { recursive: true });
  const rules = [...c.rules.values()].filter((r) => c.stats[r.key]).map(({ test: _t, ...r }) => r);
  await writeFile(join(dir(), `${c.id}.json`), JSON.stringify({
    meta: summary(c), rules, stats: c.stats, packets: Object.fromEntries(c.packets), all: c.all,
  }));
  const files = (await readdir(dir())).filter((f) => f.endsWith('.json')).sort();
  for (const f of files.slice(0, Math.max(0, files.length - MAX_SAVED))) await unlink(join(dir(), f)).catch(() => {});
}

async function stopCapture() {
  const c = current;
  if (!c || !c.running) return;
  c.running = false;
  clearInterval(c.timer); clearTimeout(c.killer);
  try { await c.stream?.stop(); } catch { /* ya cerrado */ }
  await tick(c);
  c.endedAt = Date.now();
  await persist(c).catch((e) => console.error('capture persist error', e));
}

async function startCapture(iface?: string): Promise<Capture> {
  if (current?.running) throw Object.assign(new Error('Ya hay una captura en curso'), { statusCode: 409 });
  const c: Capture = {
    id: new Date().toISOString().replace(/[-:T]/g, '').slice(0, 14) + '-' + Math.random().toString(36).slice(2, 6),
    startedAt: Date.now(), iface, running: true, rules: await loadRules(), stats: {}, packets: new Map(), all: [],
    seen: 0, ignored: 0, buf: [], last: await counters(),
  };
  current = c;
  const params = ['/tool/sniffer/quick', ...(iface ? [`=interface=${iface}`] : [])];
  try {
    c.stream = await router.stream(params, (err, d) => {
      if (err) {
        c.error = /permission|not enough|policy/i.test(err.message)
          ? `El usuario de la API necesita la política "sniff" (${err.message})` : `sniffer: ${err.message}`;
        return;
      }
      for (const row of Array.isArray(d) ? d : d ? [d] : []) {
        c.seen++;
        if (c.seen === 1) c.rawSample = row;
        const p = parsePacket(row);
        // se descarta el tráfico de la propia API (puerto del router) para no capturarnos a nosotros mismos
        if (!p || p.sport === config.router.port || p.dport === config.router.port) { c.ignored++; continue; }
        if (c.buf.length < MAX_PENDING) c.buf.push(p);
      }
    });
  } catch (e: any) {
    c.error = `No se pudo iniciar el sniffer: ${e?.message ?? e}`;
  }
  c.timer = setInterval(() => void tick(c), 1000);
  c.killer = setTimeout(() => void stopCapture(), MAX_DURATION_MS);
  return c;
}

export async function readSaved(id: string) {
  if (!ID.test(id)) throw Object.assign(new Error('ID inválido'), { statusCode: 400 });
  try { return JSON.parse(await readFile(join(dir(), `${id}.json`), 'utf8')); }
  catch { throw Object.assign(new Error('Captura no encontrada'), { statusCode: 404 }); }
}

export async function captureRoutes(app: FastifyInstance) {
  app.get('/api/capture/status', async () => {
    const c = current;
    if (!c) return { running: false };
    return {
      ...summary(c), stats: c.stats, rawSample: c.rawSample,
      rules: [...c.rules.values()].filter((r) => c.stats[r.key]).map(({ test: _t, ...r }) => r),
    };
  });

  app.post<{ Body: { interface?: string } }>('/api/capture/start', async (req) => {
    const iface = req.body?.interface;
    if (iface && !/^[\w.\-@ ]{1,32}$/.test(iface)) throw Object.assign(new Error('Interfaz inválida'), { statusCode: 400 });
    const c = await startCapture(iface || undefined);
    audit(req, 'capture-start', '/tool/sniffer/quick', { interface: iface });
    return summary(c);
  });

  app.post('/api/capture/stop', async (req) => {
    await stopCapture();
    audit(req, 'capture-stop', '/tool/sniffer/quick');
    return current ? summary(current) : { running: false };
  });

  app.get('/api/capture/list', async () => {
    const out: any[] = [];
    try {
      for (const f of (await readdir(dir())).filter((x) => x.endsWith('.json')).sort().reverse()) {
        try { out.push(JSON.parse(await readFile(join(dir(), f), 'utf8')).meta); } catch { /* fichero corrupto */ }
      }
    } catch { /* sin capturas */ }
    return out;
  });

  // Resumen de una captura guardada (reglas con actividad y contadores)
  app.get<{ Params: { id: string } }>('/api/capture/saved/:id', async (req) => {
    const j = await readSaved(req.params.id);
    return { meta: j.meta, stats: j.stats, rules: j.rules };
  });

  // Paquetes clasificados de una regla (captura en curso: id=current)
  app.get<{ Params: { id: string }; Querystring: { rule?: string } }>('/api/capture/packets/:id', async (req) => {
    const rule = req.query.rule ?? '';
    if (!/^fw-(filter|nat|mangle|raw):\*[0-9A-Fa-f]+$/.test(rule)) throw Object.assign(new Error('Regla inválida'), { statusCode: 400 });
    if (req.params.id === 'current') return current?.packets.get(rule) ?? [];
    return (await readSaved(req.params.id)).packets?.[rule] ?? [];
  });

  app.delete<{ Params: { id: string } }>('/api/capture/saved/:id', async (req) => {
    if (!ID.test(req.params.id)) throw Object.assign(new Error('ID inválido'), { statusCode: 400 });
    if (current?.id === req.params.id && current.running) throw Object.assign(new Error('Captura en curso'), { statusCode: 409 });
    await unlink(join(dir(), `${req.params.id}.json`)).catch(() => {});
    return { ok: true };
  });
}
