import type { FastifyInstance } from 'fastify';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { router, attrs } from '../routeros/client.js';
import { config } from '../config.js';
import { audit } from '../audit.js';

/**
 * Historial de IPs descartadas por las reglas drop de /ip/firewall/raw.
 * Fuente: el log del router (topic firewall). Cada regla raw con drop debe tener log=yes y un
 * log-prefix único para saber qué regla aplicó (POST /api/drops/enable-log lo configura).
 * Se lee el log al arrancar (lo que quede en memoria) y luego se sigue en vivo (follow-only).
 * Se agrega por IP + regla y se guarda en DATA_DIR/drops.json.
 */

interface Rule { id: string; comment: string; prefix: string; log: boolean; disabled: boolean }
interface Row {
  ip: string; dir: 'in' | 'out'; rule: string; ruleComment: string; prefix: string;
  count: number; first: string; last: string; protos: Record<string, number>; ports: Record<string, number>; peers: Record<string, number>; iface?: string;
  ifaces?: Record<string, number>; srcPorts?: Record<string, number>; events?: Ev[];
  /** descartado a mano (falso positivo): se sigue registrando pero se oculta por defecto */
  dismissed?: number;
}
/** Una línea del log ya desglosada. */
interface Ev {
  time: string; chain: string; inIf: string; outIf: string; srcMac?: string; state?: string; proto: string; flags?: string;
  src: string; sport?: string; dst: string; dport?: string; nat?: string; len?: number; msg: string; id?: string;
}
/** Eventos detallados que se guardan por fila (IP + regla); el resto queda en los contadores. */
const MAX_EVENTS = 300;

const file = () => join(config.dataDir, 'drops.json');
let rows = new Map<string, Row>();
let lastTime = '';
let dirty = false;
let rules: Rule[] = [];
let byPrefix = new Map<string, Rule>();
let followErr = '';
let following = false;

const PRIVATE = /^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|0\.|22[4-9]\.|2[3-5]\d\.)/;
const rowsOf = (d: any): any[] => (Array.isArray(d) ? d : d ? [d] : []);
const bump = (o: Record<string, number>, k: string | undefined, max = 30) => {
  if (!k) return;
  if (o[k] === undefined && Object.keys(o).length >= max) return;
  o[k] = (o[k] ?? 0) + 1;
};

let routerDate = '';
let routerTz = 'Europe/Madrid';
/** Hora del servidor en la zona horaria del router, con el mismo formato que el log ("YYYY-MM-DD HH:MM:SS"). */
const nowTime = () => {
  try { return new Date().toLocaleString('sv-SE', { timeZone: routerTz, hour12: false }); }
  catch { return new Date().toLocaleString('sv-SE', { hour12: false }); }
};
/** El log de RouterOS puede omitir la fecha en las entradas de hoy: se completa con la fecha del router. */
const fullTime = (t: string) => (/^\d\d:\d\d:\d\d$/.test(t ?? '') ? `${routerDate} ${t}` : String(t ?? ''));

async function loadRules() {
  const [raw, clock] = await Promise.all([router.run(['/ip/firewall/raw/print']), router.run(['/system/clock/print']).catch(() => [])]);
  if (clock[0]?.date) routerDate = clock[0].date;
  if (clock[0]?.['time-zone-name']) routerTz = clock[0]['time-zone-name'];
  rules = raw.filter((r) => r.action === 'drop' && r.dynamic !== 'true').map((r) => ({
    id: r['.id'], comment: r.comment ?? '', prefix: (r['log-prefix'] ?? '').trim(), log: r.log === 'true', disabled: r.disabled === 'true',
  }));
  byPrefix = new Map(rules.filter((r) => r.prefix).map((r) => [r.prefix, r]));
}

/** "[RAW *A] prerouting: in:pppoe-digi out:(unknown 0), ..., proto TCP (SYN), 1.2.3.4:5555->5.6.7.8:22, len 60" */
const LINE = /^(.*?)\s*\b(prerouting|output): in:(\S+) out:.*?proto (\S+)(?: \(([^)]*)\))?, (\S+?)->(\S+?), len \d+/;
const hp = (s: string) => { const m = /^(\d+\.\d+\.\d+\.\d+)(?::(\d+))?$/.exec(s); return m ? { ip: m[1], port: m[2] } : undefined; };

/** Desglosa todos los campos que RouterOS pone en la línea del log. */
function parseEvent(time: string, msg: string, m: RegExpExecArray): Ev {
  const src = hp(m[6])!; const dst = hp(m[7])!;
  const len = /, len (\d+)/.exec(msg)?.[1];
  return {
    time, chain: m[2], inIf: m[3], outIf: /out:([^,]+)/.exec(msg)?.[1]?.trim() ?? '',
    srcMac: /src-mac ([0-9a-f:]{17})/i.exec(msg)?.[1], state: /connection-state:([^\s,]+)/.exec(msg)?.[1],
    proto: m[4].toLowerCase(), flags: m[5] || undefined, src: src.ip, sport: src.port, dst: dst.ip, dport: dst.port,
    nat: /NAT ([^,]+(?:->[^,]+)?)/.exec(msg)?.[1], len: len ? Number(len) : undefined, msg,
  };
}

/** t: hora ya completa ("YYYY-MM-DD HH:MM:SS"); id: .id de la entrada del log del router. */
function ingest(time: string, message: string, id?: string) {
  const m = LINE.exec(message ?? '');
  if (!m) return;
  const rule = byPrefix.get(m[1].trim());
  if (!rule) return;
  const src = hp(m[6]); const dst = hp(m[7]);
  if (!src || !dst) return;
  const proto = m[4].toLowerCase();
  // la IP "culpable" es la externa: si el origen es local, es tráfico saliente hacia dst
  const out = PRIVATE.test(src.ip) && !PRIVATE.test(dst.ip);
  const ip = out ? dst.ip : src.ip;
  const peer = out ? src.ip : dst.ip;
  const key = `${ip}|${rule.id}`;
  const r = rows.get(key) ?? { ip, dir: out ? 'out' : 'in', rule: rule.id, ruleComment: rule.comment, prefix: rule.prefix, count: 0, first: time, last: time, protos: {}, ports: {}, peers: {} };
  r.count++; r.last = time > r.last ? time : r.last; r.ruleComment = rule.comment; r.iface = m[3];
  bump(r.protos, proto + (m[5] && proto === 'icmp' ? ` (${m[5]})` : ''), 10);
  bump(r.ports, dst.port ? `${proto}/${dst.port}` : undefined, 500);
  bump(r.peers, peer, 200);
  bump((r.ifaces ??= {}), m[3], 20);
  bump((r.srcPorts ??= {}), src.port ? `${proto}/${src.port}` : undefined, 200);
  const ev = parseEvent(time, message, m);
  if (id) ev.id = id;
  const evs = (r.events ??= []);
  if (!evs.some((e) => (id && e.id === id && e.msg === ev.msg) || (e.time === ev.time && e.msg === ev.msg))) { evs.push(ev); if (evs.length > MAX_EVENTS) evs.splice(0, evs.length - MAX_EVENTS); }
  rows.set(key, r);
  if (time > lastTime) lastTime = time;
  dirty = true;
}

async function save() {
  if (!dirty) return;
  dirty = false;
  await mkdir(config.dataDir, { recursive: true });
  await writeFile(file(), JSON.stringify({ lastTime, rows: [...rows.values()] }));
}

/** Lee lo que haya en el log de memoria y después sigue el log en vivo; se reengancha si se corta. */
async function follow() {
  if (following) return;
  following = true;
  try {
    await loadRules();
    // Lo que quede en la memoria del log: con la hora del router, saltando lo ya guardado (por .id del log o por hora)
    const since = lastTime;
    const seen = new Set<string>();
    for (const r of rows.values()) for (const e of r.events ?? []) if (e.id) seen.add(`${e.id}|${e.msg}`);
    for (const l of await router.run(['/log/print', '?topics=firewall,info'])) {
      if (seen.has(`${l['.id']}|${l.message}`)) continue;
      if (fullTime(l.time) > since) ingest(fullTime(l.time), l.message, l['.id']);
    }
    const stream = await router.stream(['/log/print', '=follow-only='], (err, d) => {
      if (err) { followErr = err.message; following = false; stream?.stop().catch(() => {}); setTimeout(follow, 15_000); return; }
      for (const l of rowsOf(d)) if (String(l.topics ?? '').includes('firewall')) ingest(nowTime(), l.message, l['.id']);
    });
    followErr = '';
  } catch (e: any) {
    followErr = e?.message ?? String(e);
    following = false;
    setTimeout(follow, 15_000);
  }
}

/** Para qué podría estar intentando usarse ese tráfico (heurística por puerto/protocolo/regla). */
const PORT_PURPOSE: Record<string, string> = {
  'tcp/21': 'FTP: fuerza bruta de credenciales o servidores FTP anónimos',
  'tcp/22': 'SSH: fuerza bruta de contraseñas para tomar control del equipo',
  'tcp/23': 'Telnet: botnets tipo Mirai buscando routers/cámaras IoT con claves por defecto',
  'tcp/2323': 'Telnet alternativo: botnets IoT (Mirai y variantes)',
  'tcp/25': 'SMTP: buscar relays abiertos para enviar spam',
  'tcp/53': 'DNS sobre TCP: transferencia de zona o resolver abierto',
  'udp/53': 'DNS: buscar resolvers abiertos para ataques de amplificación DDoS',
  'tcp/80': 'HTTP: escaneo web, exploits de paneles de administración y routers',
  'tcp/81': 'HTTP alternativo: paneles de cámaras IP/DVR vulnerables',
  'tcp/110': 'POP3: fuerza bruta de cuentas de correo',
  'udp/123': 'NTP: amplificación DDoS (monlist)',
  'tcp/135': 'MSRPC de Windows: explotación remota / gusanos',
  'udp/137': 'NetBIOS: enumeración de equipos Windows',
  'tcp/139': 'NetBIOS/SMB: acceso a recursos compartidos de Windows',
  'tcp/143': 'IMAP: fuerza bruta de cuentas de correo',
  'udp/161': 'SNMP: lectura de configuración con comunidad «public» / amplificación',
  'tcp/443': 'HTTPS: escaneo de servicios web/VPN expuestos (exploits de Fortinet, Citrix…)',
  'tcp/445': 'SMB: gusanos y ransomware (EternalBlue/WannaCry), robo de archivos',
  'udp/500': 'IKE/IPsec: sondeo de VPN',
  'tcp/1433': 'MSSQL: fuerza bruta de bases de datos SQL Server',
  'udp/1900': 'SSDP/UPnP: amplificación DDoS o abrir puertos vía UPnP',
  'tcp/2375': 'API de Docker sin TLS: desplegar contenedores de criptominería',
  'tcp/3306': 'MySQL: fuerza bruta de bases de datos',
  'tcp/3389': 'RDP (Escritorio remoto): fuerza bruta, entrada típica de ransomware',
  'udp/3478': 'STUN: sondeo de VoIP/WebRTC',
  'tcp/5060': 'SIP: fraude de llamadas VoIP (toll fraud)', 'udp/5060': 'SIP: fraude de llamadas VoIP (toll fraud)',
  'tcp/5432': 'PostgreSQL: fuerza bruta de bases de datos',
  'tcp/5555': 'ADB de Android: infectar TV boxes/móviles con botnets',
  'tcp/5900': 'VNC: control remoto de escritorio sin contraseña',
  'tcp/6379': 'Redis sin autenticación: ejecución remota / criptominería',
  'tcp/7547': 'TR-069: exploits de routers de operador (Mirai)',
  'tcp/8080': 'HTTP-proxy/alternativo: proxies abiertos y paneles web vulnerables',
  'tcp/8291': 'Winbox de MikroTik: exploits de RouterOS y fuerza bruta',
  'tcp/8443': 'HTTPS alternativo: paneles de administración expuestos',
  'tcp/8728': 'API de RouterOS: fuerza bruta contra MikroTik', 'tcp/8729': 'API-SSL de RouterOS: fuerza bruta contra MikroTik',
  'tcp/9200': 'Elasticsearch abierto: robo de datos',
  'udp/11211': 'Memcached: amplificación DDoS masiva',
  'tcp/27017': 'MongoDB sin autenticación: robo/secuestro de datos',
  'tcp/37215': 'Routers Huawei HG532: exploit para botnets',
  'tcp/52869': 'UPnP de Realtek: exploit para botnets',
};

function purpose(r: Row): string {
  const c = r.ruleComment.toLowerCase();
  const ports = Object.entries(r.ports).sort((a, b) => b[1] - a[1]);
  const protos = Object.keys(r.protos).join(' ');
  if (r.dir === 'out') {
    return /abuse/i.test(c)
      ? 'Un equipo de tu red intentó conectar con una IP de mala reputación: posible malware, rastreo, publicidad o un servicio legítimo mal puntuado'
      : 'Tráfico saliente hacia una IP bloqueada: posible malware o servicio no deseado en un equipo de la red';
  }
  if (ports.length >= 5 || /scan/.test(c)) return `Escaneo de puertos (${ports.length} puertos distintos): reconocimiento buscando servicios expuestos para atacar`;
  if (/port 0/.test(c)) return 'Paquetes al puerto 0: huella de sistema operativo (fingerprinting) o paquetes malformados';
  if (/syn\+fin|fin\+rst|syn\+rst|invalid flags/.test(c)) return 'Combinación de flags TCP inválida: escaneo sigiloso (stealth scan) o evasión de firewall';
  if (/fragment/.test(c)) return 'Paquetes fragmentados: intento de evadir el firewall o ataque de denegación de servicio';
  if (/icmp \(type 0,/.test(protos)) return 'Respuesta de ping (echo reply) a una petición hecha desde tu red: probablemente legítimo, no un ataque (la regla lo descarta por tamaño)';
  if (/icmp \(type 3,/.test(protos)) return 'ICMP «destino inalcanzable»: suele ser una respuesta legítima de la red (PMTUD), no un ataque';
  if (/icmp/.test(c) || protos.startsWith('icmp')) return /large|attack/.test(c) ? 'ICMP de gran tamaño: ping de la muerte / denegación de servicio' : 'ICMP: comprobar si la IP está viva (ping sweep)';
  if (/illegal|bogon/.test(c)) return 'IP de origen ilegal/no enrutable: falsificación de dirección (spoofing)';
  if (/dns/.test(c)) return PORT_PURPOSE['udp/53'];
  const known = ports.map(([p]) => PORT_PURPOSE[p]).find(Boolean);
  if (known) return known;
  if (/banned/.test(c)) return 'IP bloqueada manualmente (lista Banned)';
  if (/abuse/.test(c)) return `IP con mala reputación en AbuseIPDB${ports[0] ? ` intentando ${ports[0][0]}` : ''}: escaneos o ataques automatizados`;
  return ports[0] ? `Conexión no solicitada a ${ports[0][0]}` : 'Tráfico no solicitado';
}

export async function dropRoutes(app: FastifyInstance) {
  try {
    const j = JSON.parse(await readFile(file(), 'utf8'));
    lastTime = j.lastTime ?? '';
    for (const r of j.rows ?? []) rows.set(`${r.ip}|${r.rule}`, r);
  } catch { /* vacío */ }
  setInterval(() => save().catch(() => {}), 10_000).unref();
  setInterval(() => loadRules().catch(() => {}), 60_000).unref();
  follow();

  app.get('/api/drops', async () => {
    await loadRules().catch(() => {});
    return {
      rows: [...rows.values()].map(({ events, srcPorts, ...r }) => ({ ...r, purpose: purpose(r as Row), events: events?.length ?? 0 })),
      rules: rules.map((r) => ({ ...r, ok: r.log && !!r.prefix && byPrefix.get(r.prefix) === r })),
      following: following && !followErr, error: followErr,
    };
  });

  // Detalle completo de una fila: eventos guardados + líneas que aún queden en la memoria del log del router + la regla
  app.get<{ Querystring: { ip?: string; rule?: string } }>('/api/drops/detail', async (req) => {
    const r = rows.get(`${req.query.ip}|${req.query.rule}`);
    if (!r) throw Object.assign(new Error('No encontrado'), { statusCode: 404 });
    const events = [...(r.events ?? [])];
    let logErr = '';
    try {
      for (const l of await router.run(['/log/print', '?topics=firewall,info'])) {
        const msg = String(l.message ?? '');
        if (!msg.includes(r.ip)) continue;
        const m = LINE.exec(msg);
        if (!m || m[1].trim() !== r.prefix) continue;
        const time = fullTime(l.time);
        if (events.some((e) => (e.id && e.id === l['.id'] && e.msg === msg) || (e.time === time && e.msg === msg))) continue;
        const ev = parseEvent(time, msg, m); ev.id = l['.id']; events.push(ev);
      }
    } catch (e: any) { logErr = e?.message ?? String(e); }
    events.sort((a, b) => (a.time < b.time ? 1 : a.time > b.time ? -1 : 0));
    let ruleProps: Record<string, string> | null = null;
    try {
      const raw = await router.run(['/ip/firewall/raw/print', `?.id=${r.rule}`]);
      if (raw[0]) ruleProps = Object.fromEntries(Object.entries(raw[0]).filter(([k]) => k !== '.id').map(([k, v]) => [k, String(v)]));
    } catch { /* sin regla */ }
    return { row: { ...r, events: undefined, purpose: purpose(r) }, events, ruleProps, logErr, maxEvents: MAX_EVENTS };
  });

  // Descartar / recuperar un bloqueo (IP + regla)
  app.post<{ Body: { ip?: string; rule?: string; dismissed?: boolean } }>('/api/drops/dismiss', async (req) => {
    if (config.app.readOnly) throw Object.assign(new Error('La app está en modo solo lectura'), { statusCode: 403 });
    const r = rows.get(`${req.body?.ip}|${req.body?.rule}`);
    if (!r) throw Object.assign(new Error('No encontrado'), { statusCode: 404 });
    if (req.body?.dismissed === false) delete r.dismissed; else r.dismissed = Date.now();
    dirty = true; await save();
    audit(req, req.body?.dismissed === false ? 'undismiss' : 'dismiss', 'drops', { ip: r.ip, rule: r.rule });
    return { ok: true, dismissed: r.dismissed ?? null };
  });

  // Activa log=yes en todas las reglas drop de raw y asigna un log-prefix único donde falte o esté repetido
  app.post('/api/drops/enable-log', async (req) => {
    if (config.app.readOnly) throw Object.assign(new Error('La app está en modo solo lectura'), { statusCode: 403 });
    await loadRules();
    const seen = new Map<string, number>();
    for (const r of rules) if (r.prefix) seen.set(r.prefix, (seen.get(r.prefix) ?? 0) + 1);
    const changed: string[] = [];
    for (const r of rules) {
      const prefix = !r.prefix || (seen.get(r.prefix) ?? 0) > 1 ? `[RAW ${r.id}]` : undefined;
      if (r.log && !prefix) continue;
      await router.run(['/ip/firewall/raw/set', ...attrs({ '.id': r.id, log: true, 'log-prefix': prefix })]);
      changed.push(r.id);
    }
    await loadRules();
    if (changed.length) audit(req, 'enable-log', '/ip/firewall/raw', { rules: changed });
    return { ok: true, changed: changed.length };
  });
}
