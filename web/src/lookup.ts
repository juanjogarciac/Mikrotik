import { useEffect, useMemo, useReducer, useState } from 'react';
import { api, list } from './api';

export interface IpInfo { private?: boolean; pending?: boolean; unknown?: boolean; country?: string; cc?: string; flag?: string; region?: string; city?: string; isp?: string; org?: string; asn?: number; lat?: number; lon?: number }
export interface MacInfo { vendor?: string; random?: boolean; pending?: boolean }

const ipCache = new Map<string, IpInfo>();
const macCache = new Map<string, MacInfo>();

export const normMac = (m: string) => m.trim().toUpperCase().replace(/-/g, ':');
export const stripPort = (a: string) => a.replace(/:\d+$/, '');

function useRemote<T extends { pending?: boolean }>(kind: 'ip' | 'mac', items: string[], cache: Map<string, T>) {
  const [, bump] = useReducer((x: number) => x + 1, 0);
  const key = items.join(',');
  useEffect(() => {
    let dead = false; let timer: ReturnType<typeof setTimeout> | undefined; let tries = 0;
    const run = async (todo: string[]) => {
      if (dead || !todo.length) return;
      try {
        const r = await api<{ results: Record<string, T>; pending: number }>(`/api/lookup/${kind}`, { method: 'POST', body: kind === 'ip' ? { ips: todo } : { macs: todo } });
        for (const [k, v] of Object.entries(r.results)) if (!v.pending) cache.set(k, v);
        bump();
        const left = todo.filter((i) => !cache.has(i));
        if (left.length && ++tries < 40) timer = setTimeout(() => run(left), 3000);
      } catch { /* sin servicio: se deja sin información */ }
    };
    run(items.filter((i) => !cache.has(i)));
    return () => { dead = true; if (timer) clearTimeout(timer); };
  }, [key]); // eslint-disable-line react-hooks/exhaustive-deps
  return cache;
}

export const useIpInfo = (ips: string[]) => useRemote<IpInfo>('ip', ips, ipCache);
export const useMacInfo = (macs: string[]) => useRemote<MacInfo>('mac', macs, macCache);

export interface Host { mac?: string; host?: string; ip?: string }

/** Equipos conocidos de la red local: leases DHCP + tabla ARP (para resolver IP ↔ MAC ↔ nombre). */
export function useHosts(enabled: boolean) {
  const [rows, setRows] = useState<{ lease: any[]; arp: any[] }>({ lease: [], arp: [] });
  useEffect(() => {
    if (!enabled) return;
    let dead = false;
    const load = () => Promise.all([list('dhcp-lease'), list('arp').catch(() => [])])
      .then(([lease, arp]) => { if (!dead) setRows({ lease, arp }); }).catch(() => {});
    load(); const t = setInterval(load, 30000);
    return () => { dead = true; clearInterval(t); };
  }, [enabled]);
  return useMemo(() => {
    const byIp = new Map<string, Host>(); const byMac = new Map<string, Host>();
    for (const a of rows.arp) if (a.address && a['mac-address']) byIp.set(a.address, { ip: a.address, mac: normMac(a['mac-address']) });
    for (const l of rows.lease) {
      const mac = l['mac-address'] ? normMac(l['mac-address']) : undefined;
      const h: Host = { ip: l.address, mac, host: l['host-name'] || l.comment || undefined };
      if (l.address) byIp.set(l.address, { ...byIp.get(l.address), ...h });
      if (mac) byMac.set(mac, h);
    }
    for (const h of byIp.values()) if (h.mac && !byMac.has(h.mac)) byMac.set(h.mac, h);
    return { byIp, byMac };
  }, [rows]);
}
