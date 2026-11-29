import { useEffect, useMemo, useReducer, useState } from 'react';
import { api } from './api';
import { IpName } from './aliases';
import { useHosts, useIpInfo } from './lookup';
import { DataTable } from './sort';

/** Listas de IPs de la app: confiables y no confiables (con AbuseIPDB). No tocan el router. */
export type Status = 'trusted' | 'untrusted';
export interface Abuse { score: number; reports: number; country?: string; isp?: string; domain?: string; usage?: string; lastReported?: string; whitelisted?: boolean; checkedAt: number }
export interface Entry { status: Status; note?: string; at: number; abuse?: Abuse }
interface State { entries: Record<string, Entry>; checks: Record<string, Abuse>; abuseEnabled: boolean; threshold: number }

export const STATUS_LABEL: Record<Status, string> = { trusted: 'Confiable', untrusted: 'No confiable' };
const abuseUrl = (ip: string) => `https://www.abuseipdb.com/check/${encodeURIComponent(ip)}`;

let state: State = { entries: {}, checks: {}, abuseEnabled: false, threshold: 75 };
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

export async function setIpStatus(ip: string, status: Status | null) {
  const r = await api<{ entry: Entry | null }>(`/api/iplists/${encodeURIComponent(ip)}`, { method: 'PUT', body: { status } });
  if (r.entry) state.entries[ip] = r.entry; else delete state.entries[ip];
  delete state.checks[ip];
  notify();
}

export async function checkAbuse(ip: string) {
  const r = await api<{ abuse: Abuse; positive: boolean; entry: Entry | null }>(`/api/iplists/${encodeURIComponent(ip)}/abuse`, { method: 'POST' });
  if (r.entry) { state.entries[ip] = r.entry; delete state.checks[ip]; } else state.checks[ip] = r.abuse;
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
        const r = await api<{ results: Record<string, Abuse>; pending: number; entries: Record<string, Entry>; enabled: boolean }>(
          '/api/iplists/abuse-batch', { method: 'POST', body: { ips } });
        if (dead) return;
        state.entries = r.entries; state.abuseEnabled = r.enabled;
        for (const [ip, a] of Object.entries(r.results)) if (!r.entries[ip]) state.checks[ip] = a;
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
  const ab = lists.entries[ip]?.abuse ?? lists.checks[ip];
  if (!ab) return pending && lists.abuseEnabled ? <span className="muted">…</span> : null;
  if (!ab.score) return null; // 0 % = limpia: no se muestra nada
  return <a href={abuseUrl(ip)} target="_blank" rel="noreferrer" className={'abuse ' + (ab.score >= lists.threshold ? 'bad' : ab.score > 0 ? 'warn' : 'ok')}
    title={`AbuseIPDB: ${ab.score}% · ${ab.reports} reportes${ab.usage ? ' · ' + ab.usage : ''}${ab.domain ? ' · ' + ab.domain : ''} · comprobado ${new Date(ab.checkedAt).toLocaleString()}`}>
    {ab.score}%{ab.reports ? <span className="muted small"> · {ab.reports} rep.</span> : null}</a>;
}

/** Botones por IP: confiar, desconfiar e investigar en AbuseIPDB. */
export function IpListButtons({ ip, lists, abuse = true }: { ip: string; lists: State; abuse?: boolean }) {
  const [busy, setBusy] = useState(false);
  const cur = lists.entries[ip]?.status;
  const toggle = (s: Status) => setIpStatus(ip, cur === s ? null : s).catch((e) => alert(e.message));
  const investigate = async () => {
    if (!lists.abuseEnabled) { window.open(abuseUrl(ip), '_blank', 'noopener'); return; }
    setBusy(true);
    try { await checkAbuse(ip); } catch (e: any) { alert(e.message); } finally { setBusy(false); }
  };
  return (
    <span className="ipbtns">
      <button className={'icon' + (cur === 'trusted' ? ' on-ok' : '')} onClick={() => toggle('trusted')} title={cur === 'trusted' ? 'Quitar de confiables' : 'Confiar'}>👍</button>
      <button className={'icon' + (cur === 'untrusted' ? ' on-bad' : '')} onClick={() => toggle('untrusted')} title={cur === 'untrusted' ? 'Quitar de no confiables' : 'Desconfiar'}>👎</button>
      {abuse && <button className="icon" onClick={investigate} disabled={busy}
        title={lists.abuseEnabled ? 'Investigar en AbuseIPDB (con puntuación alta pasa a no confiable)' : 'Abrir en AbuseIPDB (configura ABUSEIPDB_KEY para comprobarlo automáticamente)'}>{busy ? '…' : '🔍'}</button>}
    </span>
  );
}

/** Estado de la IP en las listas + puntuación de AbuseIPDB. */
export function IpStatusBadge({ ip, lists, showStatus = true, showScore = true }: { ip: string; lists: State; showStatus?: boolean; showScore?: boolean }) {
  const e = lists.entries[ip];
  const ab = e?.abuse ?? lists.checks[ip];
  return (
    <span className="nowrap">
      {e && showStatus && <span className={`badge st-${e.status}`}>{STATUS_LABEL[e.status]}</span>}
      {ab && ab.score > 0 && showScore && <a href={abuseUrl(ip)} target="_blank" rel="noreferrer" className={'abuse ' + (ab.score >= lists.threshold ? 'bad' : 'ok')}
        title={`AbuseIPDB: ${ab.score}% · ${ab.reports} reportes${ab.usage ? ' · ' + ab.usage : ''} · comprobado ${new Date(ab.checkedAt).toLocaleString()}`}>
        {ab.score}%{ab.reports ? ` · ${ab.reports} rep.` : ''}</a>}
    </span>
  );
}

/** Página "Listas": gestionar las IPs confiables y no confiables. */
export function ListsPage() {
  const lists = useIpLists();
  const hosts = useHosts(true);
  const [tab, setTab] = useState<Status | 'all'>('all'); // arranca sin filtro
  const [addTo, setAddTo] = useState<Status>('untrusted');
  const [add, setAdd] = useState('');
  const [err, setErr] = useState('');
  useEffect(() => { reload().catch((e) => setErr(e.message)); }, []);

  const all = Object.entries(lists.entries);
  const count = (s: Status) => all.filter(([, e]) => e.status === s).length;
  const rows = useMemo(() => all.filter(([, e]) => tab === 'all' || e.status === tab).map(([ip, e]) => ({ ip, ...e })), [lists, tab]); // eslint-disable-line react-hooks/exhaustive-deps
  const info = useIpInfo(rows.map((r) => r.ip));
  useAbuse(useMemo(() => rows.map((r) => r.ip), [rows]));

  const addIp = async () => {
    const ip = add.trim();
    if (!ip) return;
    try { await setIpStatus(ip, tab === 'all' ? addTo : tab); setAdd(''); setErr(''); } catch (e: any) { setErr(e.message); }
  };

  return (
    <div>
      <div className="toolbar">
        <h2>Listas de IPs <span className="muted small">· solo en la app, no modifican el router</span></h2>
        <div className="seg"><button className={tab === 'all' ? 'on' : ''} onClick={() => setTab('all')}>Todas ({all.length})</button>{(['trusted', 'untrusted'] as Status[]).map((s) =>
          <button key={s} className={tab === s ? 'on' : ''} onClick={() => setTab(s)}>{STATUS_LABEL[s]} ({count(s)})</button>)}</div>
      </div>
      {err && <div className="error">{err}</div>}
      <div className="card">
        <div className="toolbar" style={{ marginBottom: 0 }}>
          <input placeholder="Añadir IP…" value={add} onChange={(e) => setAdd(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && addIp()} />
          {tab === 'all' && <select value={addTo} onChange={(e) => setAddTo(e.target.value as Status)}>
            {(['trusted', 'untrusted'] as Status[]).map((s) => <option key={s} value={s}>{STATUS_LABEL[s]}</option>)}</select>}
          <button className="primary" onClick={addIp}>+ Añadir a {STATUS_LABEL[tab === 'all' ? addTo : tab]}</button>
          <span className="spacer" />
          <span className="muted small">
            {lists.abuseEnabled
              ? `Las IPs públicas se consultan solas en AbuseIPDB (caché 24 h); con puntuación ≥ ${lists.threshold}% pasan a «No confiable» (salvo las marcadas como confiables). 👍/👎 de nuevo quita la IP de la lista; 🔍 fuerza la consulta.`
              : '🔍 abre la ficha en abuseipdb.com. Para comprobarlo automáticamente, configura la clave de AbuseIPDB.'}
          </span>
        </div>
      </div>
      <DataTable rows={rows} rowKey={(r) => r.ip} initial={{ key: 'at', dir: -1 }} empty="No hay IPs en esta lista"
        columns={[
          { key: 'ip', label: 'IP', render: (r) => <IpName value={r.ip} byIp={hosts.byIp} /> },
          { key: 'status', label: 'Lista', render: (r) => <span className={`badge st-${r.status}`}>{STATUS_LABEL[r.status]}</span> },
          { key: '_geo', label: 'País · ISP', get: (r) => info.get(r.ip)?.country ?? '', render: (r) => {
            const g = info.get(r.ip);
            return g?.private ? 'red local' : g?.country ? `${g.flag ?? ''} ${g.country} · ${g.isp || g.org || ''}` : '';
          } },
          { key: '_score', label: 'AbuseIPDB', get: (r) => r.abuse?.score, render: (r) => <AbuseScore ip={r.ip} lists={lists} pending /> },
          { key: 'at', label: 'Añadida', render: (r) => new Date(r.at).toLocaleString() },
          { key: '_a', label: '', sortable: false, render: (r) => <span className="nowrap">
            <IpListButtons ip={r.ip} lists={lists} />
          </span> },
        ]} />
    </div>
  );
}
