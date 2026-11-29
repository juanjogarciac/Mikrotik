import { useEffect, useReducer, useState } from 'react';
import { api } from './api';

/** Puntuaciones de AbuseIPDB (Abuse Confidence Score) de las IPs públicas, cacheadas en el servidor. */
export interface Abuse { score: number; reports: number; country?: string; isp?: string; domain?: string; usage?: string; lastReported?: string; whitelisted?: boolean; checkedAt: number }
interface State { checks: Record<string, Abuse>; abuseEnabled: boolean; threshold: number }

const abuseUrl = (ip: string) => `https://www.abuseipdb.com/check/${encodeURIComponent(ip)}`;

let state: State = { checks: {}, abuseEnabled: false, threshold: 75 };
let loaded = false;
const subs = new Set<() => void>();
const notify = () => { state = { ...state }; subs.forEach((f) => f()); };

const reload = () => api<State>('/api/iplists').then((s) => { state = s; notify(); });

export function useIpLists(): State {
  const [, bump] = useReducer((x: number) => x + 1, 0);
  useEffect(() => {
    subs.add(bump);
    if (!loaded) { loaded = true; reload().catch(() => { loaded = false; }); }
    return () => { subs.delete(bump); };
  }, []);
  return state;
}

/** true si AbuseIPDB da a la IP una puntuación igual o superior al umbral. */
export const isAbusive = (lists: State, ip: string) => (lists.checks[ip]?.score ?? 0) >= lists.threshold;

export async function checkAbuse(ip: string) {
  const r = await api<{ abuse: Abuse; positive: boolean }>(`/api/iplists/${encodeURIComponent(ip)}/abuse`, { method: 'POST' });
  state.checks[ip] = r.abuse;
  notify();
  return r;
}

/** Consulta automática en AbuseIPDB de las IPs dadas (el servidor encola, cachea 24 h y limita el cupo diario). */
export function useAbuse(ips: string[]) {
  const key = ips.join(',');
  useEffect(() => {
    if (!ips.length) return;
    let dead = false; let timer: ReturnType<typeof setTimeout> | undefined; let tries = 0;
    const run = async () => {
      try {
        const r = await api<{ results: Record<string, Abuse>; pending: number; enabled: boolean }>(
          '/api/iplists/abuse-batch', { method: 'POST', body: { ips } });
        if (dead) return;
        state.abuseEnabled = r.enabled;
        Object.assign(state.checks, r.results);
        notify();
        if (r.pending && ++tries < 60) timer = setTimeout(run, 2500);
      } catch { /* sin servicio */ }
    };
    run();
    return () => { dead = true; if (timer) clearTimeout(timer); };
  }, [key]); // eslint-disable-line react-hooks/exhaustive-deps
}

/** % de Abuse Confidence Score con enlace a la ficha de AbuseIPDB. */
export function AbuseScore({ ip, lists, pending }: { ip: string; lists: State; pending?: boolean }) {
  const ab = lists.checks[ip];
  if (!ab) return pending && lists.abuseEnabled ? <span className="muted">…</span> : null;
  if (!ab.score) return null; // 0 % = limpia: no se muestra nada
  return <a href={abuseUrl(ip)} target="_blank" rel="noreferrer" className={'abuse ' + (ab.score >= lists.threshold ? 'bad' : ab.score > 0 ? 'warn' : 'ok')}
    title={`AbuseIPDB: ${ab.score}% · ${ab.reports} reportes${ab.usage ? ' · ' + ab.usage : ''}${ab.domain ? ' · ' + ab.domain : ''} · comprobado ${new Date(ab.checkedAt).toLocaleString()}`}>
    {ab.score}%{ab.reports ? <span className="muted small"> · {ab.reports} rep.</span> : null}</a>;
}

/** Botón 🔍: consulta la IP en AbuseIPDB (o abre su ficha si no hay clave configurada). */
export function AbuseButton({ ip, lists }: { ip: string; lists: State }) {
  const [busy, setBusy] = useState(false);
  const investigate = async () => {
    if (!lists.abuseEnabled) { window.open(abuseUrl(ip), '_blank', 'noopener'); return; }
    setBusy(true);
    try { await checkAbuse(ip); } catch (e: any) { alert(e.message); } finally { setBusy(false); }
  };
  return (
    <span className="ipbtns">
      <button className="icon" onClick={investigate} disabled={busy}
        title={lists.abuseEnabled ? 'Consultar ahora en AbuseIPDB' : 'Abrir en AbuseIPDB (configura ABUSEIPDB_KEY para comprobarlo automáticamente)'}>{busy ? '…' : '🔍'}</button>
    </span>
  );
}
