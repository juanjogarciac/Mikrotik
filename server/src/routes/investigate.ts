import type { FastifyInstance } from 'fastify';
import { isIP } from 'node:net';
import { promises as dns } from 'node:dns';
import tls from 'node:tls';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import Anthropic from '@anthropic-ai/sdk';
import { config } from '../config.js';

/**
 * Investigación a fondo de una IP pública (ventana de detalle de Dropped).
 * 1) Fuentes abiertas sin clave: DNS inverso, RDAP (registro/whois), Shodan InternetDB, certificado TLS del puerto 443
 *    (suele revelar el dominio real del servicio) y rangos publicados de AWS / Google Cloud / Cloudflare.
 * 2) Si hay clave de Anthropic (ANTHROPIC_API_KEY o DATA_DIR/anthropic.key), Claude cruza esos datos con búsquedas web
 *    y explica quién está detrás, qué servicio es y si el bloqueo es un ataque o un falso positivo.
 * Solo se envían a Claude la IP pública y los datos del bloqueo (puertos, protocolo, sentido, regla); nada de la red local.
 * Resultado cacheado 7 días en DATA_DIR/investigations.json.
 */

const TTL = 7 * 24 * 3600_000;
const MODEL = 'claude-opus-5-5';
const file = () => join(config.dataDir, 'investigations.json');
let cache: Record<string, any> = {};
const save = async () => { await mkdir(config.dataDir, { recursive: true }); await writeFile(file(), JSON.stringify(cache)); };

let fileKey = '';
const loadKey = () => readFile(join(config.dataDir, 'anthropic.key'), 'utf8').then((k) => { fileKey = k.trim(); }).catch(() => { fileKey = ''; });
const apiKey = () => process.env.ANTHROPIC_API_KEY || fileKey;

const isPublic = (ip: string) => {
  if (isIP(ip) !== 4) return isIP(ip) === 6 && /^[23]/.test(ip);
  const [a, b] = ip.split('.').map(Number);
  return !(a === 0 || a === 10 || a === 127 || a >= 224 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127));
};
const withTimeout = <T>(p: Promise<T>, ms: number) => Promise.race([p, new Promise<never>((_, rej) => setTimeout(() => rej(new Error('timeout')), ms))]);
const getJson = async (url: string) => {
  const r = await fetch(url, { signal: AbortSignal.timeout(8000), headers: { Accept: 'application/rdap+json, application/json', 'User-Agent': 'mikrotik-manager' } });
  if (r.status === 404) return null;
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return r.json() as Promise<any>;
};

// ---- fuentes ----
async function rdns(ip: string) { return withTimeout(dns.reverse(ip), 4000).catch(() => [] as string[]); }

async function rdap(ip: string) {
  const j = await getJson(`https://rdap.org/ip/${encodeURIComponent(ip)}`);
  if (!j) return null;
  const vcard = (e: any) => {
    const v: any[] = e?.vcardArray?.[1] ?? [];
    const get = (k: string) => v.find((x) => x[0] === k)?.[3];
    return { name: get('fn'), email: get('email'), address: Array.isArray(get('adr')) ? get('adr').flat().filter(Boolean).join(', ') : get('adr')?.label };
  };
  const ents: any[] = [];
  const walk = (list: any[] = []) => { for (const e of list) { ents.push(e); walk(e.entities); } };
  walk(j.entities);
  const byRole = (role: string) => ents.filter((e) => (e.roles ?? []).includes(role)).map((e) => ({ handle: e.handle, ...vcard(e) }));
  return {
    name: j.name, handle: j.handle, type: j.type, country: j.country,
    range: j.startAddress && j.endAddress ? `${j.startAddress} – ${j.endAddress}` : undefined,
    cidr: (j.cidr0_cidrs ?? []).map((c: any) => `${c.v4prefix ?? c.v6prefix}/${c.length}`).join(', ') || undefined,
    registrant: byRole('registrant')[0], abuse: byRole('abuse')[0],
    remarks: (j.remarks ?? []).flatMap((r: any) => r.description ?? []).slice(0, 6),
    events: (j.events ?? []).map((e: any) => `${e.eventAction}: ${String(e.eventDate ?? '').slice(0, 10)}`),
    port43: j.port43,
  };
}

async function internetDb(ip: string) { return getJson(`https://internetdb.shodan.io/${encodeURIComponent(ip)}`); }

/** Certificado TLS que presenta la IP en el 443 (sin SNI): el CN/SAN suele ser el dominio del servicio. */
function tlsCert(ip: string, port = 443): Promise<any> {
  return new Promise((resolve) => {
    const s = tls.connect({ host: ip, port, rejectUnauthorized: false, timeout: 5000 }, () => {
      const c = s.getPeerCertificate();
      s.end();
      if (!c || !Object.keys(c).length) return resolve(null);
      resolve({
        subject: c.subject?.CN, org: c.subject?.O, issuer: [c.issuer?.O, c.issuer?.CN].filter(Boolean).join(' · '),
        san: String(c.subjectaltname ?? '').split(',').map((x) => x.trim().replace(/^DNS:/, '')).filter(Boolean).slice(0, 25),
        validFrom: c.valid_from, validTo: c.valid_to,
      });
    });
    s.on('error', () => resolve(null));
    s.on('timeout', () => { s.destroy(); resolve(null); });
  });
}

// rangos de nubes (cacheados 24 h)
type Range = { net: number; mask: number; provider: string; region?: string; service?: string };
let ranges: Range[] = []; let rangesAt = 0;
const ip2n = (ip: string) => ip.split('.').reduce((a, o) => (a << 8) + Number(o), 0) >>> 0;
const cidr = (c: string) => { const [n, l] = c.split('/'); const len = Number(l); const mask = len ? (~0 << (32 - len)) >>> 0 : 0; return { net: ip2n(n) & mask, mask }; };
async function loadRanges() {
  if (Date.now() - rangesAt < 24 * 3600_000 && ranges.length) return;
  const out: Range[] = [];
  await Promise.all([
    getJson('https://ip-ranges.amazonaws.com/ip-ranges.json').then((j) => { for (const p of j?.prefixes ?? []) out.push({ ...cidr(p.ip_prefix), provider: 'Amazon Web Services', region: p.region, service: p.service }); }).catch(() => {}),
    getJson('https://www.gstatic.com/ipranges/cloud.json').then((j) => { for (const p of j?.prefixes ?? []) if (p.ipv4Prefix) out.push({ ...cidr(p.ipv4Prefix), provider: 'Google Cloud', region: p.scope, service: p.service }); }).catch(() => {}),
    fetch('https://www.cloudflare.com/ips-v4', { signal: AbortSignal.timeout(8000) }).then((r) => r.text()).then((t) => { for (const c of t.split(/\s+/).filter((x) => x.includes('/'))) out.push({ ...cidr(c), provider: 'Cloudflare' }); }).catch(() => {}),
  ]);
  if (out.length) { ranges = out; rangesAt = Date.now(); }
}
async function cloud(ip: string) {
  if (isIP(ip) !== 4) return [];
  await loadRanges();
  const n = ip2n(ip);
  const hits = ranges.filter((r) => (n & r.mask) === r.net).sort((a, b) => b.mask - a.mask);
  // AWS repite cada rango como "AMAZON" y como el servicio concreto: se quita el genérico si hay otro
  const seen = new Set<string>();
  return hits.filter((h) => !(h.service === 'AMAZON' && hits.some((o) => o !== h && o.provider === h.provider && o.service !== 'AMAZON')))
    .map(({ provider, region, service }) => ({ provider, region, service }))
    .filter((h) => { const k = JSON.stringify(h); if (seen.has(k)) return false; seen.add(k); return true; });
}

// ---- Claude ----
const SYSTEM = `Eres analista de seguridad de redes. Ayudas al dueño de una red doméstica/pequeña oficina con un router MikroTik a entender por qué su firewall ha descartado tráfico con una IP pública.
Recibes datos de fuentes abiertas ya consultados (DNS inverso, RDAP/whois, Shodan InternetDB, certificado TLS, rangos de nubes, AbuseIPDB, geolocalización) y el resumen del bloqueo.
Usa la búsqueda web para identificar quién opera la IP y qué servicio concreto hay detrás (por ejemplo: "AWS eu-central-1 (Fráncfort), dominio tmecosys.com: nube oficial de Thermomix / Cookidoo"), y busca reportes de abuso o campañas conocidas si los hay.
Responde en español, conciso y concreto, en texto plano con estas secciones, cada una en su propia línea con el título en mayúsculas seguido de dos puntos:
VEREDICTO: una sola palabra entre Legítima, Sospechosa o Maliciosa, y entre paréntesis la confianza (alta, media o baja).
QUIÉN ES: operador, servicio/dominio y ubicación.
QUÉ HA PASADO: interpreta el bloqueo (sentido, puertos, protocolo, regla) en lenguaje claro: qué intentaba el tráfico y qué equipo/aplicación de la red podría estar implicado si es saliente.
RIESGO: valoración breve.
RECOMENDACIÓN: qué hacer (descartar como falso positivo, mantener el bloqueo, bloquear del todo, revisar un equipo, ajustar la regla...).
FUENTES: dominios o páginas consultadas.
No inventes datos: si algo no se puede confirmar, dilo.`;

async function askClaude(ip: string, osint: any, ctx: any) {
  const client = new Anthropic({ apiKey: apiKey() });
  const user = `IP: ${ip}\n\nBloqueo en el firewall:\n${JSON.stringify(ctx, null, 1)}\n\nDatos de fuentes abiertas:\n${JSON.stringify(osint, null, 1)}`;
  const messages: Anthropic.Beta.BetaMessageParam[] = [{ role: 'user', content: user }];
  let res: Anthropic.Beta.BetaMessage | undefined;
  for (let i = 0; i < 4; i++) {
    res = await client.beta.messages.create({
      model: MODEL, max_tokens: 16000, system: SYSTEM, messages,
      betas: ['server-side-fallback-2026-07-01'], fallbacks: 'default',
      output_config: { effort: 'medium' },
      tools: [{ type: 'web_search_20260209', name: 'web_search', max_uses: 6 }],
    });
    if (res.stop_reason !== 'pause_turn') break;
    messages.splice(1, messages.length - 1, { role: 'assistant', content: res.content as any });
  }
  if (!res) throw new Error('Sin respuesta');
  if (res.stop_reason === 'refusal') throw new Error('Claude ha declinado analizar esta IP');
  const text = res.content.map((b) => (b.type === 'text' ? b.text : '')).join('').trim();
  const verdict = /VEREDICTO:\s*([^\n(]+)(?:\(([^)]*)\))?/i.exec(text);
  return { text, verdict: verdict?.[1]?.trim(), confidence: verdict?.[2]?.trim(), model: res.model, at: Date.now() };
}

export async function investigateRoutes(app: FastifyInstance) {
  try { cache = JSON.parse(await readFile(file(), 'utf8')); } catch { /* vacío */ }
  await loadKey();
  setInterval(loadKey, 60_000).unref();

  app.get('/api/investigate/status', async () => ({ aiEnabled: !!apiKey() }));

  app.post<{ Body: { ip?: string; context?: any; refresh?: boolean } }>('/api/investigate', async (req) => {
    const ip = String(req.body?.ip ?? '');
    if (!isIP(ip)) throw Object.assign(new Error('IP inválida'), { statusCode: 400 });
    if (!isPublic(ip)) throw Object.assign(new Error('Solo se investigan IPs públicas'), { statusCode: 400 });
    const old = cache[ip];
    if (old && !req.body?.refresh && Date.now() - old.at < TTL && (old.ai || !apiKey())) return { ...old, cached: true, aiEnabled: !!apiKey() };

    const [ptr, reg, idb, cert, clouds] = await Promise.all([
      rdns(ip), rdap(ip).catch((e) => ({ error: e.message })), internetDb(ip).catch((e) => ({ error: e.message })), tlsCert(ip), cloud(ip).catch(() => []),
    ]);
    const osint = { reverseDns: ptr, rdap: reg, shodan: idb, tls: cert, cloud: clouds };
    // contexto del bloqueo que manda el navegador: solo datos de la IP pública y del tráfico (se descartan IPs privadas)
    const c = req.body?.context ?? {};
    const ctx = {
      sentido: c.dir === 'out' ? 'saliente (un equipo de la red intentó conectar con la IP)' : 'entrante (la IP intentó entrar en la red/router)',
      regla: String(c.rule ?? '').slice(0, 200), intentos: Number(c.count) || undefined, primero: c.first, ultimo: c.last,
      puertosDestino: c.ports, puertosOrigen: c.srcPorts, protocolos: c.protos, interfaz: c.iface,
      geo: c.geo, abuseipdb: c.abuse, intencionEstimada: c.purpose,
    };
    let ai: any = null; let aiError = '';
    if (apiKey()) {
      try { ai = await askClaude(ip, osint, ctx); } catch (e: any) {
        aiError = e instanceof Anthropic.AuthenticationError ? 'La clave de Anthropic no es válida'
          : e instanceof Anthropic.RateLimitError ? 'Límite de uso de la API de Anthropic alcanzado; prueba más tarde'
          : e instanceof Anthropic.APIError ? `API de Anthropic: ${e.status ?? ''} ${e.message}` : e?.message ?? String(e);
      }
    }
    const out = { ip, at: Date.now(), osint, ai, aiError };
    if (ai || !apiKey()) { cache[ip] = out; await save(); }
    return { ...out, cached: false, aiEnabled: !!apiKey() };
  });
}
