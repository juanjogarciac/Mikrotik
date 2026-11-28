import type { FastifyInstance } from 'fastify';
import { isIP } from 'node:net';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { config } from '../config.js';
import { audit } from '../audit.js';

/**
 * Listas de IPs de la app (no tocan el router): confiables, no confiables y peligrosas.
 * "Peligrosa" se asigna automáticamente cuando AbuseIPDB devuelve una puntuación >= ABUSE_THRESHOLD.
 * Persistencia en DATA_DIR/iplists.json.
 */
export type Status = 'trusted' | 'untrusted' | 'dangerous';
interface Abuse { score: number; reports: number; country?: string; isp?: string; domain?: string; usage?: string; lastReported?: string; whitelisted?: boolean; checkedAt: number }
interface Entry { status: Status; note?: string; at: number; abuse?: Abuse }

const STATUSES = new Set<Status>(['trusted', 'untrusted', 'dangerous']);
const ABUSE_THRESHOLD = 25;
const CHECK_TTL = 24 * 3600_000;
const DAILY_LIMIT = 900; // el plan gratuito permite 1000/día; se deja margen para las consultas manuales

const file = () => join(config.dataDir, 'iplists.json');
let entries: Record<string, Entry> = {};
let checks: Record<string, Abuse> = {}; // resultados de AbuseIPDB de IPs que no están en ninguna lista

const save = async () => {
  await mkdir(config.dataDir, { recursive: true });
  await writeFile(file(), JSON.stringify({ entries, checks }, null, 1));
};

const ipOf = (v: string) => {
  if (!isIP(v)) throw Object.assign(new Error('IP inválida'), { statusCode: 400 });
  return v;
};

async function abuseCheck(ip: string): Promise<Abuse> {
  const key = process.env.ABUSEIPDB_KEY;
  if (!key) throw Object.assign(new Error('Falta ABUSEIPDB_KEY en la configuración'), { statusCode: 501 });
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

const fresh = (ip: string) => { const a = entries[ip]?.abuse ?? checks[ip]; return a && Date.now() - a.checkedAt < CHECK_TTL ? a : undefined; };

/** Guarda el resultado; si es positivo la IP pasa a "peligrosa". */
function apply(ip: string, abuse: Abuse) {
  if (abuse.score >= ABUSE_THRESHOLD) {
    const was = entries[ip]?.status === 'dangerous';
    entries[ip] = { ...entries[ip], status: 'dangerous', at: was ? entries[ip].at : Date.now(), abuse };
    delete checks[ip];
  } else if (entries[ip]) entries[ip].abuse = abuse;
  else checks[ip] = abuse;
}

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
  try { const j = JSON.parse(await readFile(file(), 'utf8')); entries = j.entries ?? {}; checks = j.checks ?? {}; } catch { /* vacío */ }

  app.get('/api/iplists', async () => ({ entries, checks, abuseEnabled: !!process.env.ABUSEIPDB_KEY, threshold: ABUSE_THRESHOLD }));

  // Poner en una lista (status) o quitar de todas (status null)
  app.put<{ Params: { ip: string }; Body: { status?: Status | null; note?: string } }>('/api/iplists/:ip', async (req) => {
    const ip = ipOf(req.params.ip);
    const status = req.body?.status ?? null;
    if (status === null) delete entries[ip];
    else {
      if (!STATUSES.has(status)) throw Object.assign(new Error('Lista inválida'), { statusCode: 400 });
      const prev = entries[ip];
      entries[ip] = { status, note: String(req.body?.note ?? prev?.note ?? '').slice(0, 200) || undefined, at: Date.now(), abuse: prev?.abuse ?? checks[ip] };
      delete checks[ip];
    }
    await save();
    audit(req, 'iplist', ip, { status });
    return { entry: entries[ip] ?? null };
  });

  // Consultar AbuseIPDB; si es positiva (score >= umbral) se marca como peligrosa
  app.post<{ Params: { ip: string } }>('/api/iplists/:ip/abuse', async (req) => {
    const ip = ipOf(req.params.ip);
    const abuse = fresh(ip) ?? await abuseCheck(ip);
    const positive = abuse.score >= ABUSE_THRESHOLD;
    if (positive && entries[ip]?.status !== 'dangerous') audit(req, 'iplist', ip, { status: 'dangerous', score: abuse.score });
    apply(ip, abuse);
    await save();
    return { abuse, positive, entry: entries[ip] ?? null };
  });

  // Consulta automática: devuelve lo que ya se sabe y encola el resto (solo IPs públicas)
  app.post<{ Body: { ips?: string[] } }>('/api/iplists/abuse-batch', async (req) => {
    const ips = [...new Set((req.body?.ips ?? []).map(String))].filter((ip) => isIP(ip) && isPublic(ip)).slice(0, 100);
    const results: Record<string, Abuse> = {};
    let pending = 0;
    if (process.env.ABUSEIPDB_KEY) {
      for (const ip of ips) {
        const a = fresh(ip);
        if (a) results[ip] = a;
        else if (quotaOk()) { pending++; if (!queued.has(ip) && queue.length < 300) { queued.add(ip); queue.push(ip); } }
      }
      void pump();
    }
    return { results, pending, entries, enabled: !!process.env.ABUSEIPDB_KEY, quota: { used, limit: DAILY_LIMIT } };
  });
}
