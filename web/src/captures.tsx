import { useEffect, useMemo, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { api, fmtBytes } from './api';
import { DataTable } from './sort';
import { IpName } from './aliases';
import { isPrivateIp, useHosts, useIpInfo } from './lookup';
import { AbuseScore, IpListButtons, useAbuse, useIpLists } from './iplists';
import { BanButton, useBanned } from './ban';

/** Capturas de paquetes guardadas (botón «Capturar» del firewall): listado, borrado y pre-análisis. */

interface Meta { id: string; startedAt: number; endedAt?: number; iface?: string; seen: number; ignored: number; rulesHit: number; classified: number; error?: string; running?: boolean }
type Sev = 'alta' | 'media' | 'baja' | 'info';
interface Finding { sev: Sev; title: string; detail: string; evidence: string[]; suggestion: string; commands?: string[] }
interface Pkt { t: number; iface: string; dir: string; src: string; sport?: number; dst: string; dport?: number; proto: string; size: number }
interface Analysis {
  meta: Meta & { durS: number; pkts: number; bytes: number; full: boolean };
  summary: string[]; notes: string[]; counts: Record<Sev, number>; findings: Finding[];
  protocols: { proto: string; pkts: number; bytes: number }[]; ports: { service: string; pkts: number }[];
  localHosts: { ip: string; tx: number; rx: number; peers: number }[]; external: { ip: string; bytes: number; abuse?: number }[];
  conversations: { src: string; dst: string; proto: string; dport?: number; pkts: number; bytes: number; first: number; last: number }[];
  rules: { key: string; table: string; id: string; chain: string; action: string; comment: string; hits: number; matched: number }[];
  packets: Pkt[];
}

const dur = (s: number) => (s >= 60 ? `${Math.floor(s / 60)} min ${Math.round(s % 60)} s` : `${Math.round(s)} s`);
const when = (t: number) => new Date(t).toLocaleString('es-ES');
const SEV_LABEL: Record<Sev, string> = { alta: 'Alta', media: 'Media', baja: 'Baja', info: 'Info' };

export function CapturesPage() {
  const [rows, setRows] = useState<Meta[]>([]);
  const [err, setErr] = useState('');
  const [sel, setSel] = useState<Set<string>>(new Set());
  const nav = useNavigate();
  const load = () => api<Meta[]>('/api/capture/list').then((r) => { setRows(r); setErr(''); }).catch((e) => setErr(e.message));
  useEffect(() => { load(); }, []);

  const del = async (ids: string[]) => {
    if (!ids.length || !confirm(ids.length === 1 ? '¿Borrar esta captura?' : `¿Borrar ${ids.length} capturas?`)) return;
    for (const id of ids) await api(`/api/capture/saved/${encodeURIComponent(id)}`, { method: 'DELETE' }).catch((e) => alert(e.message));
    setSel(new Set()); load();
  };
  const toggle = (id: string) => setSel((s) => { const n = new Set(s); if (n.has(id)) n.delete(id); else n.add(id); return n; });

  return (
    <div>
      <div className="toolbar">
        <h2>Capturas</h2>
        <span className="muted">{rows.length} guardadas</span>
        {sel.size > 0 && <button className="danger" onClick={() => del([...sel])}>🗑 Borrar {sel.size}</button>}
      </div>
      {err && <div className="error">{err}</div>}
      <div className="muted small" style={{ marginBottom: 10 }}>
        Capturas hechas con el botón «● Capturar» en las pantallas de firewall (se guardan las 20 últimas). Pulsa una para ver su pre-análisis de seguridad.
      </div>
      <DataTable rows={rows} rowKey={(r) => r.id} initial={{ key: 'startedAt', dir: -1 }} empty="No hay capturas. Haz una desde Firewall → FW rules / Raw con «● Capturar»."
        rowClass={() => 'clickable'}
        columns={[
          { key: '_sel', label: '', sortable: false, render: (r) => <input type="checkbox" checked={sel.has(r.id)} onClick={(e) => e.stopPropagation()} onChange={() => toggle(r.id)} /> },
          { key: 'startedAt', label: 'Fecha', render: (r) => <Link to={`/capturas/${r.id}`}>{when(r.startedAt)}</Link> },
          { key: '_dur', label: 'Duración', get: (r) => (r.endedAt ?? r.startedAt) - r.startedAt, render: (r) => dur(((r.endedAt ?? r.startedAt) - r.startedAt) / 1000) },
          { key: 'iface', label: 'Interfaz', render: (r) => r.iface || <span className="muted">todas</span> },
          { key: 'seen', label: 'Paquetes vistos', render: (r) => r.seen.toLocaleString('es') },
          { key: 'classified', label: 'Clasificados', render: (r) => r.classified.toLocaleString('es') },
          { key: 'rulesHit', label: 'Reglas con actividad' },
          { key: 'error', label: 'Incidencias', render: (r) => (r.error ? <span className="bad small">{r.error}</span> : '') },
          { key: '_a', label: '', sortable: false, render: (r) => <><button onClick={() => nav(`/capturas/${r.id}`)}>🔎 Analizar</button><button className="danger" onClick={() => del([r.id])}>🗑</button></> },
        ]} />
    </div>
  );
}

function Bar({ value, max, cls = '' }: { value: number; max: number; cls?: string }) {
  return <div className="bar"><div className={cls} style={{ width: `${max ? Math.max(2, (value / max) * 100) : 0}%` }} /></div>;
}

function FindingCard({ f }: { f: Finding }) {
  const [open, setOpen] = useState(f.sev === 'alta' || f.sev === 'media');
  return (
    <div className={`finding sev-${f.sev}`}>
      <div className="finding-head clickable" onClick={() => setOpen(!open)}>
        <span className={`sev sev-${f.sev}`}>{SEV_LABEL[f.sev]}</span>
        <b>{f.title}</b>
        <span className="spacer" />
        <span className="muted">{open ? '▾' : '▸'}</span>
      </div>
      {open && <div className="finding-body">
        <p>{f.detail}</p>
        {f.evidence.length > 0 && <div className="small"><span className="muted">Evidencia:</span><ul>{f.evidence.map((e, i) => <li key={i}><code>{e}</code></li>)}</ul></div>}
        <p className="suggest">💡 <b>Sugerencia:</b> {f.suggestion}</p>
        {f.commands && <div className="cmds">
          <div className="muted small">Comandos RouterOS propuestos (revísalos antes de pegarlos en el terminal; la app no los ejecuta):</div>
          <pre>{f.commands.join('\n')}</pre>
          <button onClick={() => navigator.clipboard.writeText(f.commands!.join('\n'))}>📋 Copiar</button>
        </div>}
      </div>}
    </div>
  );
}

export function CaptureView({ readOnly }: { readOnly: boolean }) {
  const { id = '' } = useParams();
  const nav = useNavigate();
  const [a, setA] = useState<Analysis>();
  const [err, setErr] = useState('');
  const [q, setQ] = useState('');
  const hosts = useHosts(true);
  const lists = useIpLists();
  const banned = useBanned();
  useEffect(() => { api<Analysis>(`/api/capture/analysis/${encodeURIComponent(id)}`).then(setA).catch((e) => setErr(e.message)); }, [id]);

  const pub = useMemo(() => (a?.external ?? []).map((e) => e.ip).filter((ip) => !isPrivateIp(ip)), [a]);
  const info = useIpInfo(pub);
  useAbuse(pub.slice(0, 30));

  const packets = useMemo(() => {
    const s = q.trim().toLowerCase();
    const rows = (a?.packets ?? []).map((p, i) => ({ ...p, _i: i }));
    return s ? rows.filter((p) => [p.src, p.dst, p.proto, String(p.sport ?? ''), String(p.dport ?? ''), p.iface].some((v) => v.toLowerCase().includes(s))) : rows;
  }, [a, q]);

  const del = async () => {
    if (!confirm('¿Borrar esta captura?')) return;
    try { await api(`/api/capture/saved/${encodeURIComponent(id)}`, { method: 'DELETE' }); nav('/capturas'); } catch (e: any) { alert(e.message); }
  };

  if (err) return <div><Link to="/capturas">← Capturas</Link><div className="error">{err}</div></div>;
  if (!a) return <div><Link to="/capturas">← Capturas</Link><p className="muted">Analizando…</p></div>;
  const maxProto = Math.max(...a.protocols.map((p) => p.bytes), 1);
  const maxPort = Math.max(...a.ports.map((p) => p.pkts), 1);
  const geo = (ip: string) => { const g = info.get(ip); return isPrivateIp(ip) ? 'red local' : !g ? '…' : g.country ? `${g.flag ?? ''} ${g.country}` : ''; };

  return (
    <div>
      <div className="toolbar">
        <Link to="/capturas">← Capturas</Link>
        <h2>Captura del {when(a.meta.startedAt)}</h2>
        <button className="danger" onClick={del}>🗑 Borrar</button>
      </div>

      <div className="cards">
        <div className="card stat"><div className="muted small">Duración</div><div className="big">{dur(a.meta.durS)}</div><div className="muted small">{a.meta.iface || 'todas las interfaces'}</div></div>
        <div className="card stat"><div className="muted small">Paquetes analizados</div><div className="big">{a.meta.pkts.toLocaleString('es')}</div><div className="muted small">{fmtBytes(a.meta.bytes)} · vistos {a.meta.seen?.toLocaleString('es')}</div></div>
        <div className="card stat"><div className="muted small">Equipos locales / IPs públicas</div><div className="big">{a.localHosts.length} / {a.external.length}</div></div>
        <div className="card stat"><div className="muted small">Hallazgos</div><div className="big">
          {(['alta', 'media', 'baja', 'info'] as Sev[]).map((s) => <span key={s} className={`sev sev-${s}`} style={{ marginRight: 4 }}>{a.counts[s]}</span>)}</div></div>
      </div>

      <div className="card analysis">
        <h3 style={{ marginTop: 0 }}>🛡 Pre-análisis</h3>
        {a.summary.map((s, i) => <p key={i} style={{ margin: '4px 0' }}>{s}</p>)}
        {a.notes.length > 0 && <ul className="muted small">{a.notes.map((n, i) => <li key={i}>{n}</li>)}</ul>}
        <div style={{ marginTop: 10 }}>
          {a.findings.length === 0 ? <p className="muted">Sin hallazgos.</p> : a.findings.map((f, i) => <FindingCard key={i} f={f} />)}
        </div>
        <div className="muted small" style={{ marginTop: 8 }}>
          Análisis automático por heurísticas (exposición de servicios, escaneos, reputación, protocolos inseguros, DNS, fan-out, volumen). Es un punto de partida: confirma cada hallazgo antes de actuar.
        </div>
      </div>

      <div className="grid2">
        <div className="card">
          <h3 style={{ marginTop: 0 }}>Protocolos</h3>
          {a.protocols.map((p) => <div key={p.proto} className="barrow"><span>{p.proto.toUpperCase()}</span><Bar value={p.bytes} max={maxProto} /><span className="muted small">{fmtBytes(p.bytes)} · {p.pkts}</span></div>)}
        </div>
        <div className="card">
          <h3 style={{ marginTop: 0 }}>Servicios / puertos</h3>
          {a.ports.map((p) => <div key={p.service} className="barrow"><span>{p.service}</span><Bar value={p.pkts} max={maxPort} /><span className="muted small">{p.pkts}</span></div>)}
        </div>
      </div>

      <div className="grid2">
        <div className="card">
          <h3 style={{ marginTop: 0 }}>Equipos locales</h3>
          <DataTable rows={a.localHosts} rowKey={(r) => r.ip} initial={{ key: 'tx', dir: -1 }} empty="—"
            columns={[
              { key: 'ip', label: 'Equipo', render: (r) => <IpName value={r.ip} byIp={hosts.byIp} /> },
              { key: 'tx', label: '▲ Enviado', render: (r) => <span className="tx">{fmtBytes(r.tx)}</span> },
              { key: 'rx', label: '▼ Recibido', render: (r) => <span className="rx">{fmtBytes(r.rx)}</span> },
              { key: 'peers', label: 'IPs externas' },
            ]} />
        </div>
        <div className="card">
          <h3 style={{ marginTop: 0 }}>IPs públicas</h3>
          <DataTable rows={a.external.map((e) => ({ ...e, _geo: geo(e.ip), _isp: info.get(e.ip)?.isp ?? info.get(e.ip)?.org ?? '' }))} rowKey={(r) => r.ip} initial={{ key: 'bytes', dir: -1 }} empty="—"
            rowClass={(r) => (banned.has(r.ip) ? 'banned-row' : lists.entries[r.ip] ? `st-row-${lists.entries[r.ip].status}` : '')}
            columns={[
              { key: 'ip', label: 'IP', render: (r) => <IpName value={r.ip} byIp={hosts.byIp} /> },
              { key: 'bytes', label: 'Volumen', render: (r) => fmtBytes(r.bytes) },
              { key: '_geo', label: 'País' }, { key: '_isp', label: 'ISP / Org.' },
              { key: '_abuse', label: 'Abuse', get: (r) => (lists.entries[r.ip]?.abuse ?? lists.checks[r.ip])?.score ?? r.abuse, render: (r) => <AbuseScore ip={r.ip} lists={lists} pending /> },
              { key: '_a', label: '', sortable: false, render: (r) => <><IpListButtons ip={r.ip} lists={lists} />{!readOnly && <BanButton ip={r.ip} banned={banned} local={false} />}</> },
            ]} />
        </div>
      </div>

      <div className="card">
        <h3 style={{ marginTop: 0 }}>Conversaciones principales</h3>
        <DataTable rows={a.conversations} rowKey={(r) => `${r.src}>${r.dst}|${r.proto}|${r.dport}`} initial={{ key: 'bytes', dir: -1 }} empty="—"
          columns={[
            { key: 'src', label: 'Origen', render: (r) => <IpName value={r.src} byIp={hosts.byIp} /> },
            { key: 'dst', label: 'Destino', render: (r) => <IpName value={r.dst} byIp={hosts.byIp} /> },
            { key: 'proto', label: 'Proto' }, { key: 'dport', label: 'Puerto dst.' },
            { key: 'pkts', label: 'Paquetes' }, { key: 'bytes', label: 'Volumen', render: (r) => fmtBytes(r.bytes) },
            { key: '_d', label: 'Duración', get: (r) => r.last - r.first, render: (r) => dur((r.last - r.first) / 1000) },
          ]} />
      </div>

      <div className="card">
        <h3 style={{ marginTop: 0 }}>Reglas con actividad</h3>
        <DataTable rows={a.rules} rowKey={(r) => r.key} initial={{ key: 'hits', dir: -1 }} empty="—"
          columns={[
            { key: 'table', label: 'Tabla', render: (r) => r.table.replace('fw-', '') }, { key: 'chain', label: 'Cadena' },
            { key: 'action', label: 'Acción', render: (r) => <span className={`act-${r.action}`}>{r.action}</span> },
            { key: 'comment', label: 'Regla', render: (r) => r.comment || r.id },
            { key: 'hits', label: 'Paquetes (contador)' }, { key: 'matched', label: 'Clasificados' },
          ]} />
      </div>

      <div className="card">
        <div className="toolbar" style={{ marginBottom: 6 }}>
          <h3>Paquetes {a.packets.length >= 1000 && <span className="muted small">(últimos 1000)</span>}</h3>
          <input placeholder="Filtrar IP, puerto, protocolo…" value={q} onChange={(e) => setQ(e.target.value)} />
          <span className="muted">{packets.length}</span>
        </div>
        <DataTable rows={packets} rowKey={(r) => String(r._i)} initial={{ key: 't', dir: -1 }} empty="—"
          columns={[
            { key: 't', label: 'Hora', render: (r) => new Date(r.t).toLocaleTimeString('es-ES') },
            { key: 'iface', label: 'Interfaz' }, { key: 'dir', label: 'Dir.' },
            { key: 'src', label: 'Origen', render: (r) => <><IpName value={r.src} byIp={hosts.byIp} />{r.sport !== undefined && <span className="muted">:{r.sport}</span>}</> },
            { key: 'dst', label: 'Destino', render: (r) => <><IpName value={r.dst} byIp={hosts.byIp} />{r.dport !== undefined && <span className="muted">:{r.dport}</span>}</> },
            { key: 'proto', label: 'Proto' }, { key: 'size', label: 'Tamaño' },
          ]} />
      </div>
    </div>
  );
}
