import { useCallback, useEffect, useMemo, useState } from 'react';
import { api } from './api';
import { DataTable } from './sort';
import { IpName } from './aliases';
import { isPrivateIp, useHosts, useIpInfo } from './lookup';
import { AbuseScore, IpListButtons, IpStatusBadge, useAbuse, useIpLists } from './iplists';
import { BanButton, useBanned } from './ban';

/** Historial de IPs descartadas por las reglas drop de raw (a partir del log del router). */
interface DropRow {
  ip: string; dir: 'in' | 'out'; rule: string; ruleComment: string; prefix: string; count: number; first: string; last: string;
  protos: Record<string, number>; ports: Record<string, number>; peers: Record<string, number>; iface?: string; purpose: string;
}
interface DropRule { id: string; comment: string; prefix: string; log: boolean; disabled: boolean; ok: boolean }
interface Resp { rows: DropRow[]; rules: DropRule[]; following: boolean; error: string }

/** "2026-11-24 21:24:42" -> "24/11 21:24" */
const shortDate = (t: string) => { const m = /^\d{4}-(\d\d)-(\d\d) (\d\d:\d\d)/.exec(t ?? ''); return m ? `${m[2]}/${m[1]} ${m[3]}` : t; };
/** Texto recortado a n caracteres con «…»; el texto completo aparece al pasar el ratón. */
function Clip({ text, n = 20, children }: { text: string; n?: number; children?: React.ReactNode }) {
  if (!text) return null;
  return <span title={text}>{text.length > n ? text.slice(0, n).trimEnd() + '…' : text}{children}</span>;
}
const topKeys = (o: Record<string, number>, n = 4) => Object.entries(o).sort((a, b) => b[1] - a[1]).slice(0, n).map(([k]) => k);

export function DropHistory({ readOnly }: { readOnly: boolean }) {
  const [data, setData] = useState<Resp>({ rows: [], rules: [], following: false, error: '' });
  const [err, setErr] = useState('');
  const [q, setQ] = useState('');
  const [hideLocal, setHideLocal] = useState(false);
  const [hideAbuse, setHideAbuse] = useState(false);
  const [hideTrusted, setHideTrusted] = useState(false);
  const [busy, setBusy] = useState(false);
  const hosts = useHosts(true);
  const lists = useIpLists();
  const banned = useBanned();

  const load = useCallback(() => api<Resp>('/api/drops').then((d) => { setData(d); setErr(''); }).catch((e) => setErr(e.message)), []);
  useEffect(() => { load(); const t = setInterval(load, 10_000); return () => clearInterval(t); }, [load]);

  const missing = data.rules.filter((r) => !r.ok && !r.disabled);
  const enableLog = async () => {
    if (!confirm(`Se activará el registro (log=yes) en ${missing.length} reglas drop de raw y se les pondrá un log-prefix para identificarlas.\n\nCada paquete descartado generará una línea en el log del router.`)) return;
    setBusy(true);
    try { await api('/api/drops/enable-log', { method: 'POST' }); await load(); } catch (e: any) { alert(e.message); } finally { setBusy(false); }
  };
  const clear = async () => {
    if (!confirm('¿Vaciar el historial de IPs bloqueadas? (no toca el router)')) return;
    try { await api('/api/drops', { method: 'DELETE' }); await load(); } catch (e: any) { alert(e.message); }
  };

  const isLocal = (ip: string) => isPrivateIp(ip) || hosts.byIp.has(ip);
  const rows = useMemo(() => {
    const s = q.trim().toLowerCase();
    return data.rows.filter((r) => (!hideLocal || !isLocal(r.ip))
      && (!hideAbuse || !/abuseip/i.test(`${r.ruleComment} ${r.prefix}`))
      && (!hideTrusted || lists.entries[r.ip]?.status !== 'trusted')
      && (!s || [r.ip, r.ruleComment, r.purpose, ...Object.keys(r.ports), hosts.byIp.get(r.ip)?.alias ?? ''].some((v) => v.toLowerCase().includes(s))));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [data.rows, q, hideLocal, hideAbuse, hideTrusted, hosts, lists]);

  const pub = useMemo(() => [...new Set(rows.map((r) => r.ip))].filter((ip) => !isLocal(ip)).slice(0, 300),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [rows, hosts]);
  const info = useIpInfo(pub);
  useAbuse(pub);

  const view = rows.map((r) => {
    const g = info.get(r.ip);
    const local = isLocal(r.ip);
    return {
      ...r, _local: local,
      _country: local ? 'red local' : !g ? '…' : g.country ? `${g.flag ?? ''} ${g.country}` : 'sin datos',
      _isp: local ? '' : g?.isp ?? '', _org: local ? '' : g?.org ?? '', _asn: g?.asn,
      _proto: topKeys(r.protos).join(', '), _ports: topKeys(r.ports, 6).join(', '),
      _rule: r.ruleComment || r.prefix || r.rule,
    };
  });

  return (
    <div className="card">
      <div className="toolbar" style={{ marginBottom: 6 }}>
        <h3>Historial de IPs bloqueadas (drop) {data.following && <span className="live">● en vivo</span>}</h3>
        <input placeholder="Filtrar IP, regla, puerto…" value={q} onChange={(e) => setQ(e.target.value)} />
        <label className="inline"><input type="checkbox" checked={hideLocal} onChange={(e) => setHideLocal(e.target.checked)} />Ocultar redes locales</label>
        <label className="inline"><input type="checkbox" checked={hideAbuse} onChange={(e) => setHideAbuse(e.target.checked)} />Ocultar reglas AbuseIP</label>
        <label className="inline"><input type="checkbox" checked={hideTrusted} onChange={(e) => setHideTrusted(e.target.checked)} />Ocultar confiables</label>
        <span className="muted">{rows.length}/{data.rows.length}</span>
        {!readOnly && <button onClick={clear}>Vaciar</button>}
      </div>
      <div className="muted small" style={{ marginBottom: 8 }}>
        Se obtiene del log del firewall del router: una fila por IP y regla. «Entrante» = la IP externa intentó entrar; «Saliente» = un equipo de la red intentó salir hacia ella.
        País, ISP y organización desde ipwho.is; Abuse score desde AbuseIPDB. El comentario es una estimación según el puerto, el protocolo y la regla.
      </div>
      {(err || data.error) && <div className="error">{err || `Log del router: ${data.error}`}</div>}
      {missing.length > 0 && (
        <div className="warnbox">
          {missing.length} regla(s) drop de raw no registran en el log, así que sus bloqueos no aparecen aquí: {missing.map((r) => r.comment || r.id).join(' · ')}
          {!readOnly && <button className="primary" onClick={enableLog} disabled={busy}>{busy ? 'Activando…' : 'Activar registro'}</button>}
        </div>
      )}
      <DataTable rows={view} rowKey={(r) => `${r.ip}|${r.rule}`} initial={{ key: 'last', dir: -1 }} empty="Aún no hay bloqueos registrados"
        rowClass={(r) => (banned.has(r.ip) ? 'banned-row' : lists.entries[r.ip] ? `st-row-${lists.entries[r.ip].status}` : '')}
        columns={[
          { key: 'last', label: 'Último', render: (r) => <span className="nowrap" title={`Primero: ${r.first}\nÚltimo: ${r.last}`}>{shortDate(r.last)}</span> },
          { key: 'ip', label: 'IP', render: (r) => <IpName value={r.ip} byIp={hosts.byIp} /> },
          { key: 'dir', label: 'Sentido', render: (r) => (r.dir === 'in' ? <span className="rx">▼ Entrante</span> : <span className="tx">▲ Saliente</span>) },
          { key: '_rule', label: 'Regla', render: (r) => <span title={`${r.rule} · prefijo ${r.prefix}`}>{r._rule}</span> },
          { key: '_proto', label: 'Protocolo' },
          { key: '_ports', label: 'Puertos destino', render: (r) => <div className="ports" title={Object.entries(r.ports).map(([k, v]) => `${k}: ${v}`).join('\n')}>{topKeys(r.ports, 6).map((p) => <div key={p}>{p}</div>)}{Object.keys(r.ports).length > 6 && <div className="muted">+{Object.keys(r.ports).length - 6} más…</div>}</div> },
          { key: 'count', label: 'Intentos' },
          { key: '_country', label: 'País' }, { key: '_isp', label: 'ISP', render: (r) => <Clip text={r._isp} /> },
          { key: '_org', label: 'Organización', render: (r) => <Clip text={r._org + (r._asn ? ` · AS${r._asn}` : '')} n={20} /> },
          { key: '_abuse', label: 'Abuse score', get: (r) => (lists.entries[r.ip]?.abuse ?? lists.checks[r.ip])?.score, render: (r) => (r._local ? null : <AbuseScore ip={r.ip} lists={lists} pending />) },
          { key: 'purpose', label: 'Comentario (posible intención)', render: (r) => <span className="small purpose" title={r.purpose}>{r.purpose}</span> },
          { key: '_st', label: 'Estado', get: (r) => (banned.has(r.ip) ? 'banned' : lists.entries[r.ip]?.status ?? ''),
            render: (r) => <>{banned.has(r.ip) && <span className="banned-badge">Bloqueada</span>}<IpStatusBadge ip={r.ip} lists={lists} showScore={false} /></> },
          { key: '_a', label: '', sortable: false, render: (r) => <><IpListButtons ip={r.ip} lists={lists} />{!readOnly && <BanButton ip={r.ip} banned={banned} local={r._local} icon />}</> },
        ]} />
    </div>
  );
}
