import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { api, fmtBits, fmtBytes, list } from './api';
import type { ResourceDef } from './resources';
import { DataTable, Th, sortRows, useSort } from './sort';
import { IfName, IpName, useIfAliases } from './aliases';
import { useHosts, type Host } from './lookup';
import { DropHistory } from './drops';

const IF_COLS = new Set(['in-interface', 'out-interface']);
const IP_COLS = new Set(['src-address', 'dst-address', 'to-addresses']);

/** Reglas de firewall: solo lectura, contadores en vivo y captura de paquetes clasificados por regla. */

interface RuleMeta { key: string; chain: string; action: string; comment: string; summary: string; partial: boolean }
interface CapStatus {
  running: boolean; id?: string; startedAt?: number; endedAt?: number; seen?: number; ignored?: number; classified?: number; rulesHit?: number;
  error?: string; stats?: Record<string, { hits: number; matched: number }>; rules?: RuleMeta[]; rawSample?: unknown; iface?: string;
}
interface Pkt { t: number; iface: string; dir: string; src: string; sport?: number; dst: string; dport?: number; proto: string; size: number }

const ago = (t?: number) => {
  if (!t) return '';
  const s = Math.round((Date.now() - t) / 1000);
  return s < 2 ? 'ahora' : s < 60 ? `hace ${s}s` : s < 3600 ? `hace ${Math.floor(s / 60)}m` : s < 86400 ? `hace ${Math.floor(s / 3600)}h` : `hace ${Math.floor(s / 86400)}d`;
};
const dur = (ms: number) => { const s = Math.floor(ms / 1000); return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`; };
const hostport = (a: string, p?: number) => (p !== undefined ? `${a}:${p}` : a);

function top<T>(xs: T[], f: (x: T) => string | undefined, n = 5): [string, number][] {
  const m = new Map<string, number>();
  for (const x of xs) { const k = f(x); if (k) m.set(k, (m.get(k) ?? 0) + 1); }
  return [...m].sort((a, b) => b[1] - a[1]).slice(0, n);
}

export function FirewallPage({ def, readOnlyApp }: { def: ResourceDef; readOnlyApp: boolean }) {
  const [rows, setRows] = useState<any[]>([]);
  const [err, setErr] = useState('');
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [onlyActive, setOnlyActive] = useState(false);
  const [flash, setFlash] = useState<{ ids: Set<string>; n: number }>({ ids: new Set(), n: 0 });
  const [expanded, setExpanded] = useState<string | null>(null);
  const [status, setStatus] = useState<CapStatus>({ running: false });
  const [view, setView] = useState<string>('');           // '' | 'current' | id guardado
  const [viewData, setViewData] = useState<{ stats: CapStatus['stats']; rules: RuleMeta[] }>({ stats: {}, rules: [] });
  const [capErr, setCapErr] = useState('');
  const [now, setNow] = useState(Date.now());
  const prev = useRef(new Map<string, { p: number; b: number; t: number }>());
  const lastHit = useRef(new Map<string, number>());
  const { sort, toggle } = useSort();
  const ifAliases = useIfAliases();
  const hosts = useHosts(true);

  const load = useCallback(async () => {
    try {
      const r = await list(def.key);
      const t = Date.now();
      const hit = new Set<string>();
      const out = r.map((x, i) => {
        const id = x['.id'] as string;
        const p = Number(x.packets ?? 0), b = Number(x.bytes ?? 0);
        const o = prev.current.get(id);
        let pps = 0, bps = 0;
        if (o && t > o.t) {
          const dt = (t - o.t) / 1000;
          pps = Math.max(0, (p - o.p) / dt); bps = Math.max(0, ((b - o.b) * 8) / dt);
          if (p > o.p) { hit.add(id); lastHit.current.set(id, t); }
        }
        prev.current.set(id, { p, b, t });
        return { ...x, _n: i + 1, _packets: p, _bytes: b, _pps: pps, _bps: bps, _lastAt: lastHit.current.get(id) };
      });
      setRows(out); setErr('');
      setFlash((f) => ({ ids: hit, n: f.n + 1 }));
    } catch (e: any) { setErr(e.message); } finally { setLoading(false); }
  }, [def.key]);

  useEffect(() => {
    prev.current.clear(); lastHit.current.clear();
    setLoading(true); setRows([]); setFilter(''); setExpanded(null); load();
    const t = setInterval(load, 2000);
    return () => clearInterval(t);
  }, [load]);
  useEffect(() => { const t = setInterval(() => setNow(Date.now()), 1000); return () => clearInterval(t); }, []);

  // ---- captura ----
  useEffect(() => {
    const poll = () => api<CapStatus>('/api/capture/status').then((s) => {
      setStatus(s);
      if (s.running) setView((v) => v || 'current');
    }).catch(() => {});
    poll(); const t = setInterval(poll, 1500);
    return () => clearInterval(t);
  }, []);

  useEffect(() => {
    if (view === 'current') setViewData({ stats: status.stats ?? {}, rules: status.rules ?? [] });
  }, [view, status]);
  useEffect(() => {
    if (!view || view === 'current') return;
    api<any>(`/api/capture/saved/${view}`).then((j) => setViewData({ stats: j.stats, rules: j.rules })).catch((e) => setCapErr(e.message));
  }, [view]);

  const start = async () => {
    setCapErr('');
    try { await api('/api/capture/start', { method: 'POST', body: {} }); setView('current'); } catch (e: any) { setCapErr(e.message); }
  };
  const stop = async () => {
    try {
      await api('/api/capture/stop', { method: 'POST' });
      const s = await api<CapStatus>('/api/capture/status');
      setStatus(s);
      if (s.id) setView(s.id); // se muestra la captura recién hecha
    } catch (e: any) { setCapErr(e.message); }
  };
  const close = () => { setView(''); setViewData({ stats: {}, rules: [] }); setExpanded(null); };

  const metaOf = useMemo(() => new Map(viewData.rules.map((r) => [r.key, r])), [viewData]);
  const keyOf = (r: any) => `${def.key}:${r['.id']}`;

  const data = useMemo(() => rows.map((r) => {
    const s = viewData.stats?.[keyOf(r)];
    return { ...r, _cap: s?.hits ?? 0, _capm: s?.matched ?? 0 };
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }), [rows, viewData]);

  const shown = useMemo(() => {
    const f = filter.trim().toLowerCase();
    let r = data;
    if (onlyActive) r = r.filter((x) => (view ? x._cap > 0 : x._pps > 0 || (x._lastAt && now - x._lastAt < 15000)));
    if (f) r = r.filter((x) => Object.entries(x).some(([k, v]) => !k.startsWith('_') && String(v).toLowerCase().includes(f)));
    return sortRows(r, sort, (x, k) => x[k]);
  }, [data, filter, onlyActive, sort, view, now]);

  // solo las columnas que tienen algún dato en esta tabla
  const cols = useMemo(() => def.columns.filter((c) => rows.some((r) => r[c] !== undefined && r[c] !== '')), [rows, def.columns]);

  const cell = (r: any, c: string) => {
    const v = r[c] === undefined ? '' : String(r[c]);
    if (v && IF_COLS.has(c)) return <IfName name={v} aliases={ifAliases} />;
    if (v && IP_COLS.has(c)) return <IpName value={v} byIp={hosts.byIp} />;
    return v;
  };

  const label: Record<string, string> = { _n: '#', _packets: 'Paquetes', _bytes: 'Bytes', _pps: 'pkt/s', _bps: 'Tasa', _lastAt: 'Último golpe', _cap: 'En captura' };
  const viewing = view && viewData.stats ? view : '';
  const capKeys = Object.keys(viewData.stats ?? {}).filter((k) => k.startsWith(def.key + ':')).length;

  return (
    <div>
      <div className="toolbar">
        <h2>{def.title} <span className="muted small">· solo lectura</span></h2>
        <input placeholder="Filtrar…" value={filter} onChange={(e) => setFilter(e.target.value)} />
        <label className="inline"><input type="checkbox" checked={onlyActive} onChange={(e) => setOnlyActive(e.target.checked)} /> solo con actividad</label>
        <span className="muted">{shown.length}/{rows.length}</span>
      </div>
      {err && <div className="error">{err}</div>}

      <div className="card capture">
        <div className="toolbar" style={{ marginBottom: 0 }}>
          {status.running
            ? <button className="danger rec" onClick={stop}>■ Parar y guardar</button>
            : <button className="primary" onClick={start}>● Capturar</button>}
          {status.running && <span className="rec-dot">● grabando {dur(now - (status.startedAt ?? now))} · {status.seen ?? 0} paquetes vistos · {status.classified ?? 0} clasificados · {status.rulesHit ?? 0} reglas activas</span>}
          <span className="spacer" />
          {viewing && viewing !== 'current' && <button onClick={close} title="Dejar de mostrar la captura">✕ Cerrar captura</button>}
        </div>
        <div className="muted small" style={{ marginTop: 8 }}>
          La captura es global (filter, NAT, mangle y raw a la vez) y no modifica ninguna regla: lee los contadores de cada regla cada segundo y clasifica
          los paquetes vistos por el sniffer entre las reglas que se han ejecutado. Atribución aproximada; «~» = la regla tiene criterios que no se pueden comprobar desde fuera (estado de conexión, marks…).
          {viewing && <> Esta tabla: {capKeys} reglas con actividad en la captura.</>}
        </div>
        {(capErr || status.error) && <div className="error" style={{ marginTop: 8 }}>{capErr || status.error}</div>}
        {status.running && status.seen === 0 && (status.rawSample === undefined) && now - (status.startedAt ?? now) > 5000 && !status.error &&
          <div className="muted small" style={{ marginTop: 6 }}>Aún no llegan paquetes del sniffer. Si no cambia, revisa que el usuario de la API tenga la política «sniff».</div>}
      </div>

      <div className="tablewrap">
        <table>
          <thead><tr>
            <Th k="_n" sort={sort} onSort={toggle}>#</Th>
            {cols.map((c) => <Th key={c} k={c} sort={sort} onSort={toggle}>{c}</Th>)}
            {['_packets', '_bytes', '_pps', '_bps', '_lastAt'].map((c) => <Th key={c} k={c} sort={sort} onSort={toggle}>{label[c]}</Th>)}
            {viewing && <Th k="_cap" sort={sort} onSort={toggle}>{label._cap}</Th>}
          </tr></thead>
          <tbody>
            {loading && <tr><td colSpan={99} className="muted">Cargando…</td></tr>}
            {shown.map((r) => {
              const k = keyOf(r);
              const live = r._pps > 0;
              const cls = [r.disabled === 'true' ? 'off' : '', flash.ids.has(r['.id']) ? (flash.n % 2 ? 'hitA' : 'hitB') : '', 'clickable'].join(' ');
              return (
                <RuleRow key={r['.id']} cls={cls} onClick={() => setExpanded(expanded === k ? null : k)} open={expanded === k}
                  detail={<RuleDetail rule={r} ruleKey={k} view={viewing} running={status.running} meta={metaOf.get(k)} ifAliases={ifAliases} byIp={hosts.byIp} />}>
                  <td className="muted">{r._n}</td>
                  {cols.map((c) => <td key={c} title={String(r[c] ?? '')} className={c === 'action' ? `act-${r[c]}` : ''}>{cell(r, c)}</td>)}
                  <td>{r._packets.toLocaleString()}</td>
                  <td>{fmtBytes(r._bytes)}</td>
                  <td>{live && <span className="live">●</span>} {r._pps >= 1 ? r._pps.toFixed(0) : r._pps > 0 ? r._pps.toFixed(2) : ''}</td>
                  <td>{r._bps > 0 ? fmtBits(r._bps) : ''}</td>
                  <td className="muted">{ago(r._lastAt)}</td>
                  {viewing && <td>{r._cap > 0 && <>{r._cap.toLocaleString()} <span className="muted small">· {r._capm} clasif.{metaOf.get(k)?.partial ? ' ~' : ''}</span></>}</td>}
                </RuleRow>);
            })}
            {!loading && shown.length === 0 && <tr><td colSpan={99} className="muted">Sin resultados</td></tr>}
          </tbody>
        </table>
      </div>
      {def.key === 'fw-raw' && <div style={{ marginTop: 14 }}><DropHistory readOnly={readOnlyApp} /></div>}
    </div>
  );
}

function RuleRow({ cls, onClick, open, detail, children }: { cls: string; onClick: () => void; open: boolean; detail: React.ReactNode; children: React.ReactNode }) {
  return <>
    <tr className={cls} onClick={onClick}>{children}</tr>
    {open && <tr className="detail"><td colSpan={99}>{detail}</td></tr>}
  </>;
}

function RuleDetail({ rule, ruleKey, view, running, meta, ifAliases, byIp }: {
  rule: any; ruleKey: string; view: string; running: boolean; meta?: RuleMeta; ifAliases: Record<string, string>; byIp: Map<string, Host>;
}) {
  const [pk, setPk] = useState<Pkt[] | null>(null);
  useEffect(() => {
    if (!view) { setPk(null); return; }
    let dead = false;
    const go = () => api<Pkt[]>(`/api/capture/packets/${view}?rule=${encodeURIComponent(ruleKey)}`).then((p) => { if (!dead) setPk(p); }).catch(() => {});
    go();
    const t = view === 'current' && running ? setInterval(go, 2000) : undefined;
    return () => { dead = true; if (t) clearInterval(t); };
  }, [view, ruleKey, running]);

  const props = Object.entries(rule).filter(([k]) => !k.startsWith('_') && k !== '.id' && k !== 'packets' && k !== 'bytes');
  return (
    <div className="rule-detail">
      <div className="kv">{props.map(([k, v]) => <span key={k} className="kvp"><span className="muted">{k}</span> {String(v)}</span>)}</div>
      {!view && <div className="muted small" style={{ marginTop: 8 }}>Pulsa «Capturar» para ver los paquetes que ha ejecutado esta regla.</div>}
      {view && pk && (
        <div style={{ marginTop: 10 }}>
          {pk.length === 0
            ? <div className="muted small">Sin paquetes clasificados para esta regla en la captura{meta?.partial ? ' (la regla tiene criterios no evaluables, puede que el sniffer no vea su tráfico)' : ''}.</div>
            : <>
              <div className="tops">
                {([['Orígenes', top(pk, (p) => p.src), 'ip'], ['Destinos', top(pk, (p) => p.dst), 'ip'], ['Puertos destino', top(pk, (p) => (p.dport !== undefined ? `${p.proto}/${p.dport}` : p.proto)), ''], ['Interfaces', top(pk, (p) => p.iface), 'if']] as [string, [string, number][], string][])
                  .map(([t, xs, kind]) => <div key={t}><div className="muted small">{t}</div>{xs.map(([k, n]) => <div key={k} className="small">
                    {kind === 'ip' ? <IpName value={k} byIp={byIp} /> : kind === 'if' ? <IfName name={k} aliases={ifAliases} /> : k} <b>{n}</b></div>)}</div>)}
              </div>
              <DataTable<Pkt> rows={pk} initial={{ key: 't', dir: -1 }} limit={200} rowKey={(_r, i) => i} empty="Sin paquetes"
                columns={[
                  { key: 't', label: 'Hora', render: (p) => new Date(p.t).toLocaleTimeString() },
                  { key: 'iface', label: 'Interfaz', render: (p) => <IfName name={p.iface} aliases={ifAliases} /> }, { key: 'dir', label: 'Dir' },
                  { key: 'src', label: 'Origen', get: (p) => p.src, render: (p) => <IpName value={p.src} byIp={byIp}>{hostport(p.src, p.sport)}</IpName> },
                  { key: 'dst', label: 'Destino', get: (p) => p.dst, render: (p) => <IpName value={p.dst} byIp={byIp}>{hostport(p.dst, p.dport)}</IpName> },
                  { key: 'proto', label: 'Proto' }, { key: 'size', label: 'Tamaño' },
                ]} />
            </>}
        </div>)}
    </div>
  );
}
