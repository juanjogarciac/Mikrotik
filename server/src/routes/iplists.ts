import type { FastifyInstance } from 'fastify';
import { isIP } from 'node:net';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { config } from '../config.js';

/**
 * Caché de puntuaciones de AbuseIPDB (Abuse Confidence Score) de las IPs públicas vistas en la app.
 * ABUSE_THRESHOLD solo se usa para resaltar las IPs con puntuación alta.
 * Persistencia en DATA_DIR/iplists.json ({ checks }).
 */
interface Abuse { score: number; reports: number; country?: string; isp?: string; domain?: string; usage?: string; lastReported?: string; whitelisted?: boolean; checkedAt: number }
const ABUSE_THRESHOLD = 75;
const CHECK_TTL = 24 * 3600_000;
const DAILY_LIMIT = 900; // el plan gratuito permite 1000/día; se deja margen para las consultas manuales

const file = () => join(config.dataDir, 'iplists.json');
let checks: Record<string, Abuse> = {}; // resultados de AbuseIPDB por IP

const save = async () => {
  await mkdir(config.dataDir, { recursive: true });
  await writeFile(file(), JSON.stringify({ checks }, null, 1));
};

const ipOf = (v: string) => {
  if (!isIP(v)) throw Object.assign(new Error('IP inválida'), { statusCode: 400 });
  return v;
};

/** Clave de AbuseIPDB: variable ABUSEIPDB_KEY o, si no, el archivo DATA_DIR/abuseipdb.key. */
let fileKey = '';
const loadFileKey = () => readFile(join(config.dataDir, 'abuseipdb.key'), 'utf8').then((k) => { fileKey = k.trim(); }).catch(() => { fileKey = ''; });
const apiKey = (): string => process.env.ABUSEIPDB_KEY || fileKey;

async function abuseCheck(ip: string): Promise<Abuse> {
  const key = apiKey();
  if (!key) throw Object.assign(new Error('Falta la clave de AbuseIPDB (ABUSEIPDB_KEY o /data/abuseipdb.key)'), { statusCode: 501 });
  const r = await fetch(`https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`, {
    headers: { Key: key, Accept: 'application/json' }, signal: AbortSignal.timeout(8000),
  });
  const j: any = await r.json().catch(() => ({}));
  if (!r.ok) throw Object.assign(new Error(j?.errors?.[0]?.detail ?? `AbuseIPDB: HTTP ${r.status}`), { statusCode: r.status === 429 ? 429 : 502 });
  const d = j.data ?? {};
  return {
    score: Number(d.abuseConfidenceScore ?? 0), reports: Number(d.totalReports ?? 0), country: d.countryCode, isp: d.isp,
    domain: d.domain, usage: d.usageType, lastReported: d.lastReportedAt ?? undefined, whitelisted: d.isWhitelisted ?? undefined, checkedAt: Date.now(),
  };
}

/** IP pública (solo esas se consultan en AbuseIPDB). */
function isPublic(ip: string) {
  if (isIP(ip) === 4) {
    const [a, b] = ip.split('.').map(Number);
    return !(a === 0 || a === 10 || a === 127 || a >= 224 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127));
  }
  return isIP(ip) === 6 && /^[23]/.test(ip);
}

const fresh = (ip: string) => { const a = checks[ip]; return a && Date.now() - a.checkedAt < CHECK_TTL ? a : undefined; };

const apply = (ip: string, abuse: Abuse) => { checks[ip] = abuse; };

// ---- cola de consultas automáticas (1 a la vez, con cupo diario) ----
const queue: string[] = [];
const queued = new Set<string>();
let busy = false;
let day = '', used = 0, pausedUntil = 0;
const quotaOk = () => {
  const d = new Date().toISOString().slice(0, 10);
  if (d !== day) { day = d; used = 0; }
  return used < DAILY_LIMIT && Date.now() > pausedUntil;
};

async function pump() {
  if (busy) return;
  busy = true;
  while (queue.length && quotaOk()) {
    const ip = queue.shift()!;
    queued.delete(ip);
    if (fresh(ip)) continue;
    try {
      used++;
      apply(ip, await abuseCheck(ip));
      await save();
    } catch (e: any) {
      if (e.statusCode === 429) { pausedUntil = Date.now() + 15 * 60_000; console.error('AbuseIPDB: cupo agotado, pausa 15 min'); }
      else console.error('AbuseIPDB', ip, e.message);
    }
    await new Promise((r) => setTimeout(r, 400));
  }
  if (!quotaOk()) { for (const ip of queue) queued.delete(ip); queue.length = 0; }
  busy = false;
}

export async function ipListRoutes(app: FastifyInstance) {
  try {
    const j = JSON.parse(await readFile(file(), 'utf8'));
    checks = j.checks ?? {};
    // las listas confiables/no confiables ya no existen: se conserva solo su puntuación de AbuseIPDB y se borran
    if (j.entries) {
      for (const [ip, e] of Object.entries<any>(j.entries)) if (e?.abuse && !checks[ip]) checks[ip] = e.abuse;
      await save();
    }
  } catch { /* vacío */ }
  await loadFileKey();
  setInterval(loadFileKey, 60_000).unref(); // recoge la clave si se añade o cambia sin reiniciar

  app.get('/api/iplists', async () => ({ checks, abuseEnabled: !!apiKey(), threshold: ABUSE_THRESHOLD }));

  // Consultar AbuseIPDB a demanda (botón 🔍)
  app.post<{ Params: { ip: string } }>('/api/iplists/:ip/abuse', async (req) => {
    const ip = ipOf(req.params.ip);
    const abuse = fresh(ip) ?? await abuseCheck(ip);
    apply(ip, abuse);
    await save();
    return { abuse, positive: abuse.score >= ABUSE_THRESHOLD };
  });

  // Consulta automática: devuelve lo que ya se sabe y encola el resto (solo IPs públicas)
  app.post<{ Body: { ips?: string[] } }>('/api/iplists/abuse-batch', async (req) => {
    const ips = [...new Set((req.body?.ips ?? []).map(String))].filter((ip) => isIP(ip) && isPublic(ip)).slice(0, 100);
    const results: Record<string, Abuse> = {};
    let pending = 0;
    if (apiKey()) {
      for (const ip of ips) {
        const a = fresh(ip);
        if (a) results[ip] = a;
        else if (quotaOk()) { pending++; if (!queued.has(ip) && queue.length < 300) { queued.add(ip); queue.push(ip); } }
      }
      void pump();
    }
    return { results, pending, enabled: !!apiKey(), quota: { used, limit: DAILY_LIMIT } };
  });
}
