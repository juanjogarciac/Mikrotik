import type { FastifyInstance } from 'fastify';
import { isIP } from 'node:net';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { config } from '../config.js';

/**
 * Información extra de IPs (geolocalización) y MACs (fabricante).
 * - IP: ipwho.is (HTTPS, sin clave). Solo se consultan IPs públicas.
 * - MAC: api.macvendors.com. Solo se envía el OUI (primeros 3 bytes), nunca la MAC completa.
 * Las consultas se hacen desde el servidor, en cola (1 a la vez) y con caché persistente en DATA_DIR.
 */

interface IpInfo { country?: string; cc?: string; flag?: string; region?: string; city?: string; isp?: string; org?: string; asn?: number; lat?: number; lon?: number; tz?: string }
interface MacInfo { vendor?: string; random?: boolean }

const DAY = 86_400_000;
const ipCache = new Map<string, { exp: number; info: IpInfo | null }>();
const ouiCache = new Map<string, { exp: number; vendor: string | null }>();
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// ---------- persistencia ----------
const file = () => join(config.dataDir, 'lookup-cache.json');
let saveTimer: NodeJS.Timeout | undefined;
const scheduleSave = () => {
  if (saveTimer) return;
  saveTimer = setTimeout(async () => {
    saveTimer = undefined;
    try {
      await mkdir(config.dataDir, { recursive: true });
      await writeFile(file(), JSON.stringify({ ip: [...ipCache], oui: [...ouiCache] }));
    } catch (e) { console.error('lookup cache save error', e); }
  }, 5000);
};
async function loadCache() {
  try {
    const j = JSON.parse(await readFile(file(), 'utf8'));
    const now = Date.now();
    for (const [k, v] of j.ip ?? []) if (v.exp > now) ipCache.set(k, v);
    for (const [k, v] of j.oui ?? []) if (v.exp > now) ouiCache.set(k, v);
  } catch { /* sin caché previa */ }
}

// ---------- IP ----------
function isPublicIp(ip: string): boolean {
  const v = isIP(ip);
  if (v === 4) {
    const [a, b] = ip.split('.').map(Number);
    if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    if (a === 100 && b >= 64 && b <= 127) return false; // CGNAT
    return true;
  }
  if (v === 6) return /^[23]/i.test(ip); // solo unicast global 2000::/3
  return false;
}

const ipQueue: string[] = [];
const ipQueued = new Set<string>();
let ipBusy = false;

async function pumpIp() {
  if (ipBusy) return;
  ipBusy = true;
  while (ipQueue.length) {
    const ip = ipQueue.shift()!;
    ipQueued.delete(ip);
    try {
      const r = await fetch(`https://ipwho.is/${encodeURIComponent(ip)}`, { signal: AbortSignal.timeout(6000) });
      const j: any = await r.json();
      if (j?.success) {
        ipCache.set(ip, {
          exp: Date.now() + 7 * DAY,
          info: {
            country: j.country, cc: j.country_code, flag: j.flag?.emoji, region: j.region, city: j.city,
            isp: j.connection?.isp, org: j.connection?.org, asn: j.connection?.asn,
            lat: j.latitude, lon: j.longitude, tz: j.timezone?.id,
          },
        });
      } else {
        ipCache.set(ip, { exp: Date.now() + (j?.message?.match(/limit/i) ? 10 * 60_000 : DAY), info: null });
      }
    } catch {
      ipCache.set(ip, { exp: Date.now() + 5 * 60_000, info: null }); // reintento en 5 min
    }
    scheduleSave();
    await sleep(300);
  }
  ipBusy = false;
}

// ---------- MAC ----------
const MAC = /^([0-9A-F]{2}:){5}[0-9A-F]{2}$/;
const normMac = (m: string) => m.trim().toUpperCase().replace(/-/g, ':');

const ouiQueue: string[] = [];
const ouiQueued = new Set<string>();
let ouiBusy = false;

async function pumpOui() {
  if (ouiBusy) return;
  ouiBusy = true;
  while (ouiQueue.length) {
    const oui = ouiQueue.shift()!;
    ouiQueued.delete(oui);
    try {
      const r = await fetch(`https://api.macvendors.com/${encodeURIComponent(oui)}`, { signal: AbortSignal.timeout(6000) });
      if (r.status === 200) ouiCache.set(oui, { exp: Date.now() + 90 * DAY, vendor: (await r.text()).trim() });
      else if (r.status === 404) ouiCache.set(oui, { exp: Date.now() + 90 * DAY, vendor: null });
      else if (r.status === 429) { ouiQueue.push(oui); ouiQueued.add(oui); await sleep(3000); }
      else ouiCache.set(oui, { exp: Date.now() + 10 * 60_000, vendor: null });
    } catch {
      ouiCache.set(oui, { exp: Date.now() + 5 * 60_000, vendor: null });
    }
    scheduleSave();
    await sleep(1200); // el servicio gratuito admite ~1 consulta/s
  }
  ouiBusy = false;
}

export async function lookupRoutes(app: FastifyInstance) {
  await loadCache();

  app.post<{ Body: { ips?: string[] } }>('/api/lookup/ip', async (req) => {
    const ips = [...new Set((req.body?.ips ?? []).map(String))].slice(0, 200);
    const results: Record<string, IpInfo & { private?: boolean; pending?: boolean; unknown?: boolean }> = {};
    let pending = 0;
    const now = Date.now();
    for (const ip of ips) {
      if (!isIP(ip)) continue;
      if (!isPublicIp(ip)) { results[ip] = { private: true }; continue; }
      const c = ipCache.get(ip);
      if (c && c.exp > now) { results[ip] = c.info ?? { unknown: true }; continue; }
      results[ip] = { pending: true };
      pending++;
      if (!ipQueued.has(ip) && ipQueue.length < 500) { ipQueued.add(ip); ipQueue.push(ip); }
    }
    void pumpIp();
    return { results, pending };
  });

  app.post<{ Body: { macs?: string[] } }>('/api/lookup/mac', async (req) => {
    const macs = [...new Set((req.body?.macs ?? []).map((m) => normMac(String(m))))].filter((m) => MAC.test(m)).slice(0, 200);
    const results: Record<string, MacInfo & { pending?: boolean }> = {};
    let pending = 0;
    const now = Date.now();
    for (const mac of macs) {
      if (parseInt(mac.slice(0, 2), 16) & 2) { results[mac] = { random: true, vendor: 'MAC privada/aleatoria' }; continue; }
      const oui = mac.slice(0, 8);
      const c = ouiCache.get(oui);
      if (c && c.exp > now) { results[mac] = { vendor: c.vendor ?? 'Desconocido' }; continue; }
      results[mac] = { pending: true };
      pending++;
      if (!ouiQueued.has(oui) && ouiQueue.length < 500) { ouiQueued.add(oui); ouiQueue.push(oui); }
    }
    void pumpOui();
    return { results, pending };
  });
}
