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
    const cached = entries[ip]?.abuse ?? checks[ip];
    const abuse = cached && Date.now() - cached.checkedAt < CHECK_TTL ? cached : await abuseCheck(ip);
    const positive = abuse.score >= ABUSE_THRESHOLD;
    if (positive) {
      if (entries[ip]?.status !== 'dangerous') audit(req, 'iplist', ip, { status: 'dangerous', score: abuse.score });
      entries[ip] = { ...entries[ip], status: 'dangerous', at: entries[ip]?.status === 'dangerous' ? entries[ip].at : Date.now(), abuse };
      delete checks[ip];
    } else if (entries[ip]) entries[ip].abuse = abuse;
    else checks[ip] = abuse;
    await save();
    return { abuse, positive, entry: entries[ip] ?? null };
  });
}
