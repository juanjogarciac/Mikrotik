import type { FastifyInstance } from 'fastify';
import { Socket } from 'node:net';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { router } from '../routeros/client.js';
import { config } from '../config.js';
import { audit } from '../audit.js';

/**
 * Escaneo de puertos TCP (connect) de los equipos activos de la LAN (leases DHCP "bound").
 * Se hace desde el servidor de la app, no desde el router. Solo IPs privadas.
 * Modos: "quick" (puertos habituales) o "full" (1-65535).
 */

export const SERVICES: Record<number, string> = {
  20: 'ftp-data', 21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'dns', 67: 'dhcp', 69: 'tftp', 80: 'http', 81: 'http-alt', 88: 'kerberos',
  110: 'pop3', 111: 'rpcbind', 119: 'nntp', 123: 'ntp', 135: 'msrpc', 137: 'netbios-ns', 139: 'netbios-ssn', 143: 'imap', 161: 'snmp',
  179: 'bgp', 389: 'ldap', 443: 'https', 445: 'smb', 465: 'smtps', 500: 'ike', 515: 'printer', 548: 'afp', 554: 'rtsp', 587: 'submission',
  631: 'ipp', 636: 'ldaps', 873: 'rsync', 853: 'dns-tls', 990: 'ftps', 993: 'imaps', 995: 'pop3s', 1080: 'socks', 1194: 'openvpn',
  1433: 'mssql', 1521: 'oracle', 1723: 'pptp', 1883: 'mqtt', 1900: 'upnp', 2049: 'nfs', 2375: 'docker', 2376: 'docker-tls', 3000: 'http-dev',
  3128: 'squid', 3306: 'mysql', 3389: 'rdp', 3478: 'stun', 4433: 'https-alt', 5000: 'upnp/http', 5001: 'https-alt', 5060: 'sip', 5222: 'xmpp',
  5353: 'mdns', 5357: 'wsd', 5432: 'postgresql', 5555: 'adb', 5900: 'vnc', 5985: 'winrm', 6379: 'redis', 6443: 'kubernetes', 6466: 'androidtv',
  6467: 'androidtv', 6668: 'tuya', 7000: 'airplay', 7100: 'airplay', 8000: 'http-alt', 8008: 'chromecast', 8009: 'chromecast', 8080: 'http-proxy',
  8081: 'http-alt', 8083: 'http-alt', 8086: 'influxdb', 8088: 'http-alt', 8123: 'home-assistant', 8291: 'winbox', 8443: 'https-alt',
  8728: 'routeros-api', 8729: 'routeros-api-tls', 8883: 'mqtts', 8888: 'http-alt', 9000: 'http-alt', 9090: 'prometheus', 9100: 'jetdirect',
  9200: 'elasticsearch', 9443: 'https-alt', 10000: 'webmin', 11211: 'memcached', 27017: 'mongodb', 32400: 'plex', 49152: 'upnp', 62078: 'iphone-sync',
};
const QUICK_PORTS = [...new Set([...Object.keys(SERVICES).map(Number), ...Array.from({ length: 1024 }, (_, i) => i + 1)])].sort((a, b) => a - b);

const CONCURRENCY = 800;
const TIMEOUT_MS = 600;

interface Open { port: number; service?: string }
interface HostResult { ip: string; host?: string; ports: Open[]; scannedAt: number; partial?: boolean }
interface Job {
  running: boolean; mode: 'quick' | 'full'; startedAt: number; finishedAt?: number;
  hosts: string[]; doneHosts: number; checked: number; total: number; error?: string; stopped?: boolean;
}

const file = () => join(config.dataDir, 'portscan.json');
let results: Record<string, HostResult> = {};
let job: Job | null = null;
let cancel = false;

const save = async () => {
  await mkdir(config.dataDir, { recursive: true });
  await writeFile(file(), JSON.stringify(results));
};

const isPrivate = (ip: string) => /^(10\.\d+|192\.168|172\.(1[6-9]|2\d|3[01]))\.\d+\.\d+$/.test(ip);

function probe(ip: string, port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const s = new Socket();
    let done = false;
    const end = (ok: boolean) => { if (done) return; done = true; s.destroy(); resolve(ok); };
    s.setTimeout(TIMEOUT_MS);
    s.once('connect', () => end(true));
    s.once('timeout', () => end(false));
    s.once('error', () => end(false));
    s.connect(port, ip);
  });
}

async function run(targets: { ip: string; host?: string }[], ports: number[]) {
  const found = new Map<string, Open[]>(targets.map((t) => [t.ip, []]));
  const hostLeft = new Map<string, number>(targets.map((t) => [t.ip, ports.length]));
  // Todas las combinaciones IP×puerto, intercaladas por host para repartir la carga entre equipos
  let i = 0;
  const total = targets.length * ports.length;
  const next = () => (i < total ? { ip: targets[i % targets.length].ip, port: ports[Math.floor(i++ / targets.length)] } : null);

  const worker = async () => {
    for (let t = next(); t && !cancel; t = next()) {
      if (await probe(t.ip, t.port)) found.get(t.ip)!.push({ port: t.port, service: SERVICES[t.port] });
      job!.checked++;
      const left = hostLeft.get(t.ip)! - 1;
      hostLeft.set(t.ip, left);
      if (left === 0) {
        job!.doneHosts++;
        const h = targets.find((x) => x.ip === t.ip)!;
        results[t.ip] = { ip: t.ip, host: h.host, ports: found.get(t.ip)!.sort((a, b) => a.port - b.port), scannedAt: Date.now() };
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(CONCURRENCY, total) }, worker));
  if (cancel) {
    // guarda lo encontrado hasta ahora de los equipos sin terminar, marcado como parcial
    for (const t of targets) if ((hostLeft.get(t.ip) ?? 0) > 0) {
      results[t.ip] = { ip: t.ip, host: t.host, ports: found.get(t.ip)!.sort((a, b) => a.port - b.port), scannedAt: Date.now(), partial: true };
    }
  }
}

export async function portScanRoutes(app: FastifyInstance) {
  try { results = JSON.parse(await readFile(file(), 'utf8')); } catch { results = {}; }

  app.get('/api/portscan', async () => ({ job, results }));

  app.post<{ Body: { mode?: string } }>('/api/portscan/start', async (req) => {
    if (job?.running) throw Object.assign(new Error('Ya hay un escaneo en marcha'), { statusCode: 409 });
    const mode = req.body?.mode === 'full' ? 'full' : 'quick';
    const leases = await router.run(['/ip/dhcp-server/lease/print', '?status=bound']);
    const targets = leases
      .filter((l: any) => l.address && isPrivate(l.address) && l.disabled !== 'true')
      .map((l: any) => ({ ip: String(l.address), host: l.comment || l['host-name'] || undefined }));
    if (!targets.length) throw Object.assign(new Error('No hay equipos activos (leases "bound") en la LAN'), { statusCode: 400 });
    const ports = mode === 'full' ? Array.from({ length: 65535 }, (_, i) => i + 1) : QUICK_PORTS;
    cancel = false;
    job = { running: true, mode, startedAt: Date.now(), hosts: targets.map((t) => t.ip), doneHosts: 0, checked: 0, total: targets.length * ports.length };
    audit(req, 'portscan', 'lan', { mode, hosts: targets.length });
    void run(targets, ports)
      .catch((e) => { job!.error = e.message; })
      .finally(async () => { job!.running = false; job!.finishedAt = Date.now(); job!.stopped = cancel; await save().catch(() => {}); });
    return { job };
  });

  app.post('/api/portscan/stop', async () => {
    if (job?.running) cancel = true;
    return { ok: true };
  });
}
