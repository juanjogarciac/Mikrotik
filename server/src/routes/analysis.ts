import type { FastifyInstance } from 'fastify';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { config } from '../config.js';
import { readSaved } from './capture.js';
import { SERVICES } from './portscan.js';
import { router } from '../routeros/client.js';

/**
 * Pre-análisis de una captura guardada: estadísticas + hallazgos de seguridad con sugerencias.
 * Heurísticas de analista de red/SOC: exposición de servicios, escaneos, protocolos inseguros,
 * DNS que evita el router, fan-out anómalo, subidas grandes, IPs con mala reputación, ruido de LAN…
 */

interface Pkt { t: number; iface: string; dir: string; src: string; sport?: number; dst: string; dport?: number; proto: string; size: number; smac?: string; dmac?: string }
interface RuleMeta { key: string; table: string; id: string; chain: string; action: string; comment: string; summary: string; partial: boolean }
type Sev = 'alta' | 'media' | 'baja' | 'info';
interface Finding { sev: Sev; title: string; detail: string; evidence: string[]; suggestion: string; commands?: string[] }

const PRIVATE = /^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/;
const MULTI = /^(22[4-9]|23\d|255)\./;
const isLocalIp = (ip: string) => PRIVATE.test(ip);
const isPublicIp = (ip: string) => !PRIVATE.test(ip) && !MULTI.test(ip) && !ip.startsWith('0.');
const svc = (proto: string, port?: number) => (port === undefined ? proto : `${proto}/${port}${SERVICES[port] ? ` (${SERVICES[port]})` : ''}`);
const inc = <K>(m: Map<K, number>, k: K, v = 1) => m.set(k, (m.get(k) ?? 0) + v);
const top = <K>(m: Map<K, number>, n = 10) => [...m].sort((a, b) => b[1] - a[1]).slice(0, n);
const fmtB = (b: number) => (b > 1e9 ? `${(b / 1e9).toFixed(2)} GB` : b > 1e6 ? `${(b / 1e6).toFixed(1)} MB` : b > 1e3 ? `${(b / 1e3).toFixed(1)} KB` : `${b} B`);

// Servicios que nunca deberían recibir conexiones desde Internet
const SENSITIVE: Record<number, string> = {
  21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 135: 'MSRPC', 139: 'NetBIOS', 161: 'SNMP', 445: 'SMB', 1433: 'MSSQL', 1900: 'UPnP/SSDP',
  2323: 'Telnet', 3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL', 5555: 'ADB', 5900: 'VNC', 6379: 'Redis', 7547: 'TR-069', 8291: 'Winbox',
  8728: 'API RouterOS', 8729: 'API-SSL RouterOS', 9200: 'Elasticsearch', 11211: 'Memcached', 27017: 'MongoDB',
};
// Protocolos en claro o peligrosos si salen hacia Internet
const CLEARTEXT_OUT: Record<number, [Sev, string]> = {
  21: ['media', 'FTP envía usuario y contraseña sin cifrar'],
  23: ['alta', 'Telnet envía todo (incluidas contraseñas) sin cifrar'],
  25: ['media', 'SMTP directo a Internet desde un equipo: típico de malware que envía spam'],
  110: ['media', 'POP3 sin cifrar expone las credenciales del correo'],
  143: ['media', 'IMAP sin cifrar expone las credenciales del correo'],
  445: ['alta', 'SMB hacia Internet: puede filtrar hashes NTLM y es vector de gusanos/ransomware'],
  139: ['alta', 'NetBIOS hacia Internet: no debería salir nunca de la LAN'],
  3389: ['media', 'RDP saliente: escritorio remoto hacia Internet, verifica que es intencionado'],
  5900: ['media', 'VNC saliente sin cifrar'],
  6667: ['alta', 'IRC: canal clásico de control de botnets'],
  1080: ['media', 'SOCKS: posible proxy/túnel'],
  4444: ['alta', 'Puerto 4444: típico de shells reversas (Metasploit)'],
};

async function abuseScores(): Promise<Map<string, number>> {
  const out = new Map<string, number>();
  try {
    const j = JSON.parse(await readFile(join(config.dataDir, 'iplists.json'), 'utf8'));
    for (const [ip, a] of Object.entries<any>(j.checks ?? {})) if (a?.score !== undefined) out.set(ip, a.score);
    for (const [ip, e] of Object.entries<any>(j.entries ?? {})) {
      if (e?.abuse?.score !== undefined) out.set(ip, e.abuse.score);
      if (e?.status === 'untrusted' && !out.has(ip)) out.set(ip, 100);
    }
  } catch { /* sin listas */ }
  return out;
}

// Túneles y acceso remoto: publican o controlan equipos de la LAN saltándose el firewall del router
const TUNNELS: Record<string, [Sev, string, string]> = {
  'udp/7844': ['media', 'Cloudflare Tunnel (cloudflared)', 'Publica servicios internos en Internet sin abrir puertos: el firewall del router no ve ni filtra quién entra por el túnel.'],
  'tcp/7844': ['media', 'Cloudflare Tunnel (cloudflared)', 'Publica servicios internos en Internet sin abrir puertos: el firewall del router no ve ni filtra quién entra por el túnel.'],
  'udp/41641': ['baja', 'Tailscale', 'VPN mesh: da acceso remoto a la LAN fuera del control del router.'],
  'tcp/5938': ['media', 'TeamViewer', 'Control remoto del equipo desde Internet. Vector habitual de estafas de «soporte técnico».'],
  'tcp/6568': ['media', 'AnyDesk', 'Control remoto del equipo desde Internet. Vector habitual de estafas de «soporte técnico».'],
  'tcp/7070': ['baja', 'AnyDesk (relay)', 'Control remoto del equipo desde Internet.'],
  'tcp/1194': ['baja', 'OpenVPN', 'Túnel VPN saliente: el tráfico dentro no lo inspecciona el router.'], 'udp/1194': ['baja', 'OpenVPN', 'Túnel VPN saliente: el tráfico dentro no lo inspecciona el router.'],
  'tcp/9001': ['media', 'Tor (ORPort)', 'Conexión a la red Tor: anonimización; también usada por malware para su C2.'],
  'tcp/9050': ['media', 'Tor (SOCKS)', 'Proxy de Tor.'],
  'tcp/22': ['baja', 'SSH saliente', 'Sesiones SSH hacia Internet: legítimo para administradores, pero también permite túneles (-R/-D) que saltan el firewall.'],
};

export function analyze(j: any, abuse: Map<string, number>, own: Set<string> = new Set()) {
  const rules: RuleMeta[] = j.rules ?? [];
  const stats: Record<string, { hits: number; matched: number }> = j.stats ?? {};
  const meta = j.meta ?? {};
  // las IPs del propio router (incluida la pública de la WAN) cuentan como «nuestras»
  const isLocal = (ip: string) => isLocalIp(ip) || own.has(ip);
  const isPublic = (ip: string) => isPublicIp(ip) && !own.has(ip);

  // Paquetes: muestra completa si existe (capturas nuevas) o unión de los clasificados (capturas antiguas)
  let pkts: Pkt[] = j.all ?? [];
  const full = pkts.length > 0;
  const byRule = new Map<string, Pkt[]>(Object.entries(j.packets ?? {}));
  if (!full) {
    const seen = new Set<string>();
    for (const arr of byRule.values()) for (const p of arr) {
      const k = `${p.t}|${p.src}|${p.sport}|${p.dst}|${p.dport}|${p.size}`;
      if (!seen.has(k)) { seen.add(k); pkts.push(p); }
    }
    pkts = pkts.sort((a, b) => a.t - b.t);
  }

  const t0 = pkts[0]?.t ?? meta.startedAt; const t1 = pkts[pkts.length - 1]?.t ?? meta.endedAt;
  const durS = Math.max(1, ((meta.endedAt ?? t1) - meta.startedAt) / 1000);
  const bytes = pkts.reduce((a, p) => a + (p.size || 0), 0);

  // ---- agregados ----
  const protoB = new Map<string, number>(); const protoP = new Map<string, number>();
  const hostTx = new Map<string, number>(); const hostRx = new Map<string, number>();
  const extB = new Map<string, number>(); const portP = new Map<string, number>();
  const conv = new Map<string, { src: string; dst: string; proto: string; dport?: number; pkts: number; bytes: number; first: number; last: number }>();
  const inboundPorts = new Map<string, Set<number>>(); // ip externa -> puertos sensibles/distintos tocados en la LAN o router
  const inboundTargets = new Map<string, Set<string>>(); // ip externa -> IPs internas/routers distintas
  const fanout = new Map<string, Set<string>>(); // local -> IPs externas distintas
  const fanoutPorts = new Map<string, Set<number>>(); // local -> puertos externos distintos
  const upload = new Map<string, number>(); // local|externa -> bytes subidos
  const dnsOut = new Map<string, Map<string, number>>(); // local -> resolvers externos
  const clear = new Map<string, Map<string, number>>(); // "puerto" -> local->paquetes
  const badPeers = new Map<string, { score: number; locals: Set<string>; pkts: number }>();
  const icmpIn = new Map<string, number>();
  const tunnels = new Map<string, Map<string, number>>(); // 'udp/7844' -> local -> paquetes
  let bcast = 0; let mdns = 0; let ssdp = 0; let quic = 0; let dot = 0;

  for (const p of pkts) {
    const proto = p.proto || '?';
    inc(protoB, proto, p.size); inc(protoP, proto);
    if (isLocal(p.src)) inc(hostTx, p.src, p.size); if (isLocal(p.dst)) inc(hostRx, p.dst, p.size);
    if (isPublic(p.dst)) inc(extB, p.dst, p.size); if (isPublic(p.src)) inc(extB, p.src, p.size);
    const svcPort = p.dport !== undefined && (p.sport === undefined || p.dport <= p.sport || SERVICES[p.dport]) ? p.dport : p.sport;
    if (svcPort !== undefined) inc(portP, svc(proto, svcPort));
    const ck = `${p.src}>${p.dst}|${proto}|${p.dport ?? ''}`;
    const c = conv.get(ck) ?? { src: p.src, dst: p.dst, proto, dport: p.dport, pkts: 0, bytes: 0, first: p.t, last: p.t };
    c.pkts++; c.bytes += p.size; c.last = p.t; conv.set(ck, c);

    if (MULTI.test(p.dst) || p.dst.endsWith('.255')) bcast++;
    if (p.dport === 5353) mdns++; if (p.dport === 1900) ssdp++;
    if (proto === 'udp' && (p.dport === 443 || p.sport === 443)) quic++;
    if (p.dport === 853) dot++;

    // entrante desde Internet
    if (isPublic(p.src) && isLocal(p.dst) && !(p.sport !== undefined && SERVICES[p.sport] && (p.dport ?? 0) > 1024)) {
      if (p.dport !== undefined && (proto === 'tcp' || proto === 'udp')) {
        (inboundPorts.get(p.src) ?? inboundPorts.set(p.src, new Set()).get(p.src)!).add(p.dport);
        (inboundTargets.get(p.src) ?? inboundTargets.set(p.src, new Set()).get(p.src)!).add(p.dst);
      }
      if (proto === 'icmp') inc(icmpIn, p.src);
    }
    // saliente hacia Internet
    // saliente: solo equipos reales de la LAN (la IP WAN del router es la misma conexión tras el NAT)
    if (isLocalIp(p.src) && !own.has(p.src) && isPublic(p.dst)) {
      (fanout.get(p.src) ?? fanout.set(p.src, new Set()).get(p.src)!).add(p.dst);
      if (p.dport !== undefined) (fanoutPorts.get(p.src) ?? fanoutPorts.set(p.src, new Set()).get(p.src)!).add(p.dport);
      inc(upload, `${p.src}|${p.dst}`, p.size);
      if (p.dport === 53) { const m = dnsOut.get(p.src) ?? dnsOut.set(p.src, new Map()).get(p.src)!; inc(m, p.dst); }
      const tk = `${proto}/${p.dport}`;
      if (TUNNELS[tk]) { const m = tunnels.get(tk) ?? tunnels.set(tk, new Map()).get(tk)!; inc(m, p.src); }
      if (p.dport !== undefined && CLEARTEXT_OUT[p.dport]) { const m = clear.get(String(p.dport)) ?? clear.set(String(p.dport), new Map()).get(String(p.dport))!; inc(m, p.src); }
    }
    for (const [ext, loc] of [[p.dst, p.src], [p.src, p.dst]]) {
      const s = abuse.get(ext);
      if (s !== undefined && s >= 50 && isPublic(ext)) {
        const b = badPeers.get(ext) ?? { score: s, locals: new Set<string>(), pkts: 0 };
        b.pkts++; if (isLocal(loc)) b.locals.add(loc); badPeers.set(ext, b);
      }
    }
  }

  // ---- hallazgos ----
  const F: Finding[] = [];
  const acceptedFromWan = rules.filter((r) => r.action === 'accept' && (r.chain === 'input' || r.chain === 'forward') && stats[r.key]?.hits
    && (byRule.get(r.key) ?? []).some((p) => isPublic(p.src) && !/established|related/.test(r.summary)));

  // 1) servicios sensibles alcanzados desde Internet
  const exposed = new Map<number, Set<string>>();
  for (const [ext, ports] of inboundPorts) for (const port of ports) if (SENSITIVE[port]) (exposed.get(port) ?? exposed.set(port, new Set()).get(port)!).add(ext);
  for (const [port, srcs] of exposed) {
    const accepted = acceptedFromWan.some((r) => (byRule.get(r.key) ?? []).some((p) => p.dport === port && isPublic(p.src)));
    F.push({
      sev: accepted ? 'alta' : 'media',
      title: `${SENSITIVE[port]} (${port}) recibe conexiones desde Internet`,
      detail: accepted
        ? `Hay paquetes desde IPs públicas hacia el puerto ${port} que una regla ACCEPT deja pasar. ${SENSITIVE[port]} es objetivo constante de fuerza bruta y exploits automatizados.`
        : `IPs públicas intentan llegar al puerto ${port}. No se ve una regla accept que lo permita, así que probablemente se está descartando, pero confirma que el servicio no está expuesto.`,
      evidence: [...srcs].slice(0, 8).map((s) => `${s} → ${port}`),
      suggestion: accepted
        ? `Cierra ${SENSITIVE[port]} a Internet: limítalo a la LAN o a una lista de IPs de confianza, o accede por VPN (WireGuard ya lo tienes).`
        : 'Mantén el drop. Si el servicio no se usa desde fuera, puedes añadir estas IPs a la lista Banned o dejar que las reglas raw las paren antes.',
      commands: accepted ? [`/ip firewall filter add chain=input protocol=${port === 53 || port === 161 || port === 1900 || port === 11211 ? 'udp' : 'tcp'} dst-port=${port} in-interface-list=WAN action=drop comment="Cerrar ${SENSITIVE[port]} a WAN" place-before=0`] : undefined,
    });
  }

  // 2) escaneos
  for (const [ext, ports] of inboundPorts) {
    const targets = inboundTargets.get(ext)!;
    if (ports.size >= 8) F.push({
      sev: 'media', title: `Escaneo de puertos desde ${ext}`,
      detail: `${ext} ha probado ${ports.size} puertos distintos en ${targets.size} destino(s) durante la captura: reconocimiento automático buscando servicios abiertos.`,
      evidence: [`Puertos: ${[...ports].sort((a, b) => a - b).slice(0, 25).join(', ')}${ports.size > 25 ? '…' : ''}`, `Destinos: ${[...targets].slice(0, 5).join(', ')}`],
      suggestion: 'Bloquéala en raw (antes de conntrack) y considera una regla de detección de escaneos que meta al origen en una lista temporal.',
      commands: [`/ip firewall address-list add list=Banned address=${ext} comment="Escaneo detectado"`,
        '/ip firewall raw add chain=prerouting in-interface-list=WAN protocol=tcp psd=21,3s,3,1 action=add-src-to-address-list address-list=Banned address-list-timeout=1d comment="Auto-ban escáneres"'],
    });
    else if (targets.size >= 5) F.push({
      sev: 'media', title: `Barrido horizontal desde ${ext}`,
      detail: `${ext} contacta ${targets.size} direcciones distintas en el/los puerto(s) ${[...ports].join(', ')}: busca equipos con ese servicio.`,
      evidence: [...targets].slice(0, 8), suggestion: 'Bloquéala (lista Banned) y revisa que ninguno de esos destinos tenga el servicio publicado.',
    });
  }

  // 3) reputación
  for (const [ext, b] of [...badPeers].sort((a, b) => b[1].score - a[1].score).slice(0, 10)) {
    F.push({
      sev: b.score >= 75 ? 'alta' : 'media',
      title: `Tráfico con IP de mala reputación ${ext} (${b.score}%)`,
      detail: `AbuseIPDB / tus listas puntúan ${ext} con ${b.score}%. ${b.locals.size ? `Equipos de tu red implicados: ${[...b.locals].join(', ')}.` : ''} Si la conexión la inicia un equipo interno, puede ser malware, adware o un servicio legítimo mal puntuado (CDN compartida).`,
      evidence: [`${b.pkts} paquetes`],
      suggestion: b.locals.size ? 'Revisa qué proceso del equipo genera esa conexión (netstat/Monitor de recursos). Si no es legítimo, bloquéala y analiza el equipo con un antivirus.' : 'Bloquéala en la lista Banned.',
      commands: [`/ip firewall address-list add list=Banned address=${ext}`],
    });
  }

  // 4) protocolos inseguros hacia Internet
  for (const [port, m] of clear) {
    const [sev, why] = CLEARTEXT_OUT[Number(port)];
    F.push({
      sev, title: `Uso de ${svc('tcp', Number(port))} hacia Internet`, detail: why,
      evidence: top(m, 6).map(([h, n]) => `${h}: ${n} paquetes`),
      suggestion: Number(port) === 445 || Number(port) === 139 ? 'Bloquea SMB/NetBIOS saliente en el firewall: nunca debe salir de la LAN.' : 'Sustitúyelo por la versión cifrada (SFTP/SSH/IMAPS/SMTPS/VPN) o bloquéalo si no es necesario.',
      commands: Number(port) === 445 || Number(port) === 139 ? ['/ip firewall filter add chain=forward protocol=tcp dst-port=139,445 out-interface-list=WAN action=drop comment="Bloquear SMB a Internet" place-before=0'] : undefined,
    });
  }

  // 4b) túneles / acceso remoto
  for (const [k, m] of tunnels) {
    const [sev, name, why] = TUNNELS[k];
    F.push({
      sev, title: `${name} activo en ${[...m.keys()].slice(0, 3).join(', ')}`, detail: why,
      evidence: top(m, 6).map(([h, n]) => `${h} → ${k}: ${n} paquetes`),
      suggestion: name.startsWith('Cloudflare')
        ? 'Confirma que ese equipo debe publicar servicios (p. ej. tu servidor). Revisa en el panel de Cloudflare Zero Trust qué hostnames expone y protégelos con Access (login) si no son públicos.'
        : 'Verifica que es intencionado y quién lo usa. Si no lo reconoces, bloquéalo en forward y revisa el equipo.',
    });
  }

  // 5) DNS que evita el router
  if (dnsOut.size) {
    const ev = [...dnsOut].slice(0, 8).map(([h, m]) => `${h} → ${[...m.keys()].slice(0, 3).join(', ')}`);
    F.push({
      sev: 'baja', title: `${dnsOut.size} equipo(s) usan DNS externo directamente`,
      detail: 'Estos equipos resuelven nombres contra servidores de Internet en vez del router. Esquivan cualquier filtrado DNS y es una técnica habitual de malware y de dispositivos IoT con DNS fijo.',
      evidence: ev,
      suggestion: 'Si quieres controlar la resolución, redirige todo el DNS de la LAN al router con NAT (y bloquea DoT/853 si aplica).',
      commands: ['/ip firewall nat add chain=dstnat in-interface-list=LAN protocol=udp dst-port=53 action=redirect to-ports=53 comment="Forzar DNS del router"',
        '/ip firewall nat add chain=dstnat in-interface-list=LAN protocol=tcp dst-port=53 action=redirect to-ports=53'],
    });
  }
  if (dot) F.push({ sev: 'info', title: 'DNS sobre TLS (853) en uso', detail: `${dot} paquetes a puerto 853: algún equipo usa DNS cifrado (Android «DNS privado», navegadores…). Es bueno para la privacidad, pero no pasa por el DNS del router.`, evidence: [], suggestion: 'Solo actúa si necesitas filtrar DNS de forma centralizada.' });

  // 6) fan-out anómalo (muchos destinos/puertos desde un equipo)
  for (const [h, dsts] of fanout) {
    const ports = fanoutPorts.get(h) ?? new Set();
    const odd = [...ports].filter((p) => ![80, 443, 53, 123, 853, 993, 587, 465, 5223, 3478, 19302].includes(p));
    if (dsts.size >= 40 || odd.length >= 15) F.push({
      sev: odd.length >= 15 ? 'media' : 'baja',
      title: `${h} habla con ${dsts.size} IPs externas${odd.length >= 15 ? ` y ${odd.length} puertos poco comunes` : ''}`,
      detail: odd.length >= 15
        ? 'Un patrón de muchos destinos con puertos altos/no estándar es típico de P2P (torrent, juegos, videollamadas) pero también de bots o equipos comprometidos que escanean.'
        : 'Muchos destinos distintos suele ser navegación normal (CDNs, anuncios, telemetría). Revísalo si es un dispositivo que debería ser «tranquilo» (cámara, impresora, enchufe).',
      evidence: [`Puertos no estándar: ${odd.slice(0, 20).join(', ')}${odd.length > 20 ? '…' : ''}`],
      suggestion: 'Identifica el equipo (alias/DHCP) y confirma que su comportamiento es esperado; si es IoT, aíslalo en una VLAN o lista sin acceso a Internet.',
    });
  }

  // 7) subidas grandes
  const totalUp = [...upload.values()].reduce((a, b) => a + b, 0);
  for (const [k, b] of top(upload, 3)) {
    const [h, ext] = k.split('|');
    if (b > 20e6 || (b > 5e6 && b > totalUp * 0.6)) F.push({
      sev: 'baja', title: `Subida grande: ${h} → ${ext} (${fmtB(b)})`,
      detail: 'Un volumen de subida alto hacia un único destino puede ser una copia en la nube, una videollamada… o exfiltración de datos.',
      evidence: [`${fmtB(b)} en ${Math.round(durS)} s`], suggestion: 'Confirma que el destino es un servicio conocido (columna ISP/organización en Torch o en esta captura).',
    });
  }

  // 8) ICMP entrante abundante
  for (const [ext, n] of icmpIn) if (n >= 50) F.push({ sev: 'baja', title: `Mucho ICMP desde ${ext}`, detail: `${n} paquetes ICMP desde ${ext}. Puede ser monitorización (ping), un barrido o un intento de flood.`, evidence: [], suggestion: 'Limita ICMP entrante por tasa (limit=) en lugar de aceptarlo sin control.', commands: ['/ip firewall filter add chain=input protocol=icmp in-interface-list=WAN limit=10,20:packet action=accept place-before=0'] });

  // 9) ruido de LAN
  if (ssdp + mdns > pkts.length * 0.1 && ssdp + mdns > 50) F.push({ sev: 'info', title: 'Mucho tráfico de descubrimiento (SSDP/mDNS)', detail: `${ssdp} paquetes SSDP y ${mdns} mDNS. Es normal con Chromecast, Smart TV, impresoras, Apple… pero UPnP permite a los equipos abrir puertos en el router por su cuenta.`, evidence: [], suggestion: 'Comprueba que UPnP está desactivado en el router si no lo necesitas (/ip upnp).', commands: ['/ip upnp set enabled=no'] });
  if (quic) F.push({ sev: 'info', title: 'QUIC (UDP/443) en uso', detail: `${quic} paquetes QUIC: HTTP/3 de Google, YouTube, Meta, Cloudflare… Es normal; solo ten en cuenta que muchos filtros web no lo inspeccionan.`, evidence: [], suggestion: 'Sin acción salvo que hagas filtrado web.' });

  // 10) reglas drop que trabajan mucho
  for (const r of rules.filter((x) => (x.action === 'drop' || x.action === 'reject') && stats[x.key]?.hits > 100)) {
    const arr = byRule.get(r.key) ?? [];
    const srcs = new Map<string, number>(); for (const p of arr) inc(srcs, p.src);
    F.push({
      sev: 'info', title: `La regla «${r.comment || r.id}» (${r.table.replace('fw-', '')}) descartó ${stats[r.key].hits} paquetes`,
      detail: `Está haciendo su trabajo. Orígenes más frecuentes: ${top(srcs, 4).map(([s, n]) => `${s} (${n})`).join(', ') || 'sin clasificar'}.`,
      evidence: [], suggestion: r.table === 'fw-filter' ? 'Si el origen es siempre el mismo y externo, moverlo a raw (lista Banned) ahorra CPU: se descarta antes de conntrack.' : 'Sin acción.',
    });
  }

  // 11) calidad de la captura
  const notes: string[] = [];
  if (!full) notes.push('Captura antigua: solo se guardaron los paquetes clasificados por regla, así que el análisis ve una parte del tráfico.');
  if (meta.seen && meta.ignored / meta.seen > 0.5) notes.push(`El ${Math.round((meta.ignored / meta.seen) * 100)} % de lo visto se ignoró (tráfico de la propia API de la app o paquetes no IPv4).`);
  if (rules.some((r) => r.action === 'fasttrack-connection' && stats[r.key]?.hits)) notes.push('Fasttrack está activo: el tráfico ya establecido no pasa por el firewall, así que los contadores y la atribución a reglas infravaloran las conexiones largas.');
  if (durS < 30) notes.push(`La captura es corta (${Math.round(durS)} s): los patrones lentos (fuerza bruta espaciada, beaconing) no se aprecian. Para detectar eso, captura 5–15 min.`);

  const order: Record<Sev, number> = { alta: 0, media: 1, baja: 2, info: 3 };
  F.sort((a, b) => order[a.sev] - order[b.sev]);
  const count = (s: Sev) => F.filter((f) => f.sev === s).length;
  const verdict = count('alta') ? 'Hay hallazgos de prioridad ALTA que conviene revisar ya.'
    : count('media') ? 'No hay nada crítico, pero sí puntos de prioridad media que merece la pena corregir.'
      : 'El tráfico capturado parece normal; solo hay observaciones informativas o de baja prioridad.';
  const localHosts = new Set([...hostTx.keys(), ...hostRx.keys()]);
  const summaryText = [
    `Captura de ${Math.round(durS)} s${meta.iface ? ` en ${meta.iface}` : ' en todas las interfaces'}: ${pkts.length.toLocaleString('es')} paquetes analizados (${fmtB(bytes)}, ${(pkts.length / durS).toFixed(1)} paq/s).`,
    `${localHosts.size} equipos locales y ${extB.size} IPs públicas. Protocolo dominante: ${top(protoP, 1)[0]?.[0]?.toUpperCase() ?? '-'}; servicio más usado: ${top(portP, 1)[0]?.[0] ?? '-'}.`,
    verdict,
  ];

  return {
    meta: { ...meta, durS, pkts: pkts.length, bytes, full, t0, t1 },
    summary: summaryText, notes,
    counts: { alta: count('alta'), media: count('media'), baja: count('baja'), info: count('info') },
    findings: F,
    protocols: top(protoP, 10).map(([k, n]) => ({ proto: k, pkts: n, bytes: protoB.get(k) ?? 0 })),
    ports: top(portP, 15).map(([k, n]) => ({ service: k, pkts: n })),
    localHosts: [...localHosts].map((h) => ({ ip: h, tx: hostTx.get(h) ?? 0, rx: hostRx.get(h) ?? 0, peers: fanout.get(h)?.size ?? 0 }))
      .sort((a, b) => b.tx + b.rx - a.tx - a.rx).slice(0, 25),
    external: top(extB, 30).map(([ip, b]) => ({ ip, bytes: b, abuse: abuse.get(ip) })),
    conversations: [...conv.values()].sort((a, b) => b.bytes - a.bytes).slice(0, 50),
    rules: rules.filter((r) => stats[r.key]).map((r) => ({ ...r, hits: stats[r.key].hits, matched: stats[r.key].matched }))
      .sort((a, b) => b.hits - a.hits),
    packets: pkts.slice(-1000),
  };
}

export async function analysisRoutes(app: FastifyInstance) {
  app.get<{ Params: { id: string } }>('/api/capture/analysis/:id', async (req) => {
    const own = new Set<string>();
    for (const a of await router.run(['/ip/address/print']).catch(() => [])) if (a.address) own.add(String(a.address).split('/')[0]);
    return analyze(await readSaved(req.params.id), await abuseScores(), own);
  });
}
