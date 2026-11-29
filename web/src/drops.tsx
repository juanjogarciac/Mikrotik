import { Fragment, useCallback, useEffect, useMemo, useState } from 'react';
import { api } from './api';
import { DataTable } from './sort';
import { IpName } from './aliases';
import { isPrivateIp, normMac, useHosts, useIpInfo, useMacInfo, type IpInfo } from './lookup';
import { useAbuse, useIpLists, type Abuse } from './iplists';
import { BanButton, useBanned } from './ban';

/** Historial de IPs descartadas por las reglas drop de raw (a partir del log del router). */
interface DropRow {
  ip: string; dir: 'in' | 'out'; rule: string; ruleComment: string; prefix: string; count: number; first: string; last: string;
  protos: Record<string, number>; ports: Record<string, number>; peers: Record<string, number>; iface?: string; purpose: string;
  ifaces?: Record<string, number>; srcPorts?: Record<string, number>; events?: number; dismissed?: number;
}
interface Ev {
  time: string; chain: string; inIf: string; outIf: string; srcMac?: string; state?: string; proto: string; flags?: string;
  src: string; sport?: string; dst: string; dport?: string; nat?: string; len?: number; msg: string;
}
interface Detail { row: DropRow; events: Ev[]; ruleProps: Record<string, string> | null; logErr: string; maxEvents: number }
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

type Hosts = ReturnType<typeof useHosts>;
type Lists = ReturnType<typeof useIpLists>;

/** "icmp (type 3, code 3)" -> "icmp 3/3" (más estrecho); el texto completo va en el title. */
const shortProto = (p: string) => p.replace(/^icmp \(type (\d+), code (\d+)\)$/, 'icmp $1/$2');
const sorted = (o: Record<string, number> = {}) => Object.entries(o).sort((a, b) => b[1] - a[1]);
/** Segundos entre dos fechas "YYYY-MM-DD HH:MM:SS" del router. */
const secs = (a: string, b: string) => (new Date(b.replace(' ', 'T')).getTime() - new Date(a.replace(' ', 'T')).getTime()) / 1000;
const fmtDur = (s: number) => {
  if (!isFinite(s) || s < 0) return '';
  if (s < 60) return `${Math.round(s)} s`;
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  return [d && `${d} d`, h && `${h} h`, m && `${m} min`].filter(Boolean).join(' ');
};
const DirIcon = ({ dir }: { dir: 'in' | 'out' }) => (dir === 'in'
  ? <span className="rx diricon" title="Entrante: la IP externa intentó entrar">▼</span>
  : <span className="tx diricon" title="Saliente: un equipo de la red intentó salir hacia ella">▲</span>);

/** Abuse score en dos líneas: porcentaje y nº de reportes. */
function AbuseCell({ ab, lists, pending }: { ab?: Abuse; lists: Lists; pending: boolean }) {
  if (!ab) return pending && lists.abuseEnabled ? <span className="muted">…</span> : null;
  if (!ab.score) return <span className="muted small">0%</span>;
  return <div className="abuse2" title={`AbuseIPDB: ${ab.score}% · ${ab.reports} reportes${ab.usage ? ' · ' + ab.usage : ''}`}>
    <div className={'abuse ' + (ab.score >= lists.threshold ? 'bad' : 'warn')}>{ab.score}%</div>
    {ab.reports ? <div className="muted small">{ab.reports} rep.</div> : null}</div>;
}

/** Nombre del equipo de la red: comentario del lease DHCP (o nombre DHCP), buscando por IP o por MAC. */
const hostName = (hosts: Hosts, ip?: string, mac?: string) =>
  (ip && (hosts.byIp.get(ip)?.alias || hosts.byIp.get(ip)?.host)) || (mac && (hosts.byMac.get(normMac(mac))?.alias || hosts.byMac.get(normMac(mac))?.host)) || '';

const Toggle = ({ on, set, children, title }: { on: boolean; set: (v: boolean) => void; children: React.ReactNode; title?: string }) =>
  <button className={'chip' + (on ? ' on' : '')} onClick={() => set(!on)} title={title}>{children}</button>;

async function setDismissed(ip: string, rule: string, dismissed: boolean) {
  await api('/api/drops/dismiss', { method: 'POST', body: { ip, rule, dismissed } });
}
/** Botón descartar / recuperar (falso positivo). */
function DismissButton({ row, onDone, big }: { row: { ip: string; rule: string; dismissed?: number }; onDone: () => void; big?: boolean }) {
  const on = !!row.dismissed;
  const click = async () => {
    if (!on && !confirm(`¿Descartar el bloqueo de ${row.ip}? Se marca como revisado/falso positivo y se oculta de la lista (se sigue registrando; puedes verlo con «Ver descartadas»).`)) return;
    try { await setDismissed(row.ip, row.rule, !on); onDone(); } catch (e: any) { alert(e.message); }
  };
  return big
    ? <button className={'dismiss-btn' + (on ? ' on' : '')} onClick={click}>{on ? '↩ Recuperar' : '✔ Descartar'}</button>
    : <button className={'icon' + (on ? ' on-ok' : '')} onClick={click} title={on ? 'Descartada: pulsa para recuperarla' : 'Descartar (revisado / falso positivo): se oculta de la lista'}>{on ? '↩' : '✔'}</button>;
}

export function DropHistory({ readOnly }: { readOnly: boolean }) {
  const [data, setData] = useState<Resp>({ rows: [], rules: [], following: false, error: '' });
  const [err, setErr] = useState('');
  const [q, setQ] = useState('');
  const [hideLocal, setHideLocal] = useState(false);
  const [hideAbuse, setHideAbuse] = useState(false);
  const [onlyIn, setOnlyIn] = useState(false);
  const [onlyOut, setOnlyOut] = useState(false);
  const [showDismissed, setShowDismissed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [open, setOpen] = useState<{ ip: string; rule: string } | null>(null);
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

  const isLocal = (ip: string) => isPrivateIp(ip) || hosts.byIp.has(ip);
  const base = useMemo(() => data.rows.filter((r) => (!hideLocal || !isLocal(r.ip))
      && (!hideAbuse || !/abuseip/i.test(`${r.ruleComment} ${r.prefix}`))
      && (!onlyIn || r.dir === 'in') && (!onlyOut || r.dir === 'out') && (showDismissed || !r.dismissed)),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [data.rows, hideLocal, hideAbuse, onlyIn, onlyOut, showDismissed, hosts]);

  const pub = useMemo(() => [...new Set(base.map((r) => r.ip))].filter((ip) => !isLocal(ip)).slice(0, 300),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [base, hosts]);
  const info = useIpInfo(pub);
  useAbuse(pub);

  const view = base.map((r) => {
    const g = info.get(r.ip);
    const local = isLocal(r.ip);
    const ab = lists.checks[r.ip];
    const row = {
      ...r, _local: local,
      _name: hostName(hosts, r.ip),
      _country: local ? 'red local' : !g ? '…' : g.country ? `${g.flag ?? ''} ${g.country}` : 'sin datos',
      _isp: local ? '' : g?.isp ?? '', _org: local ? '' : g?.org ?? '', _asn: g?.asn,
      _protos: sorted(r.protos).map(([k]) => k),
      _rule: r.ruleComment || r.prefix || r.rule,
      _abuse: ab?.score,
    };
    // texto en el que busca el filtro: todas las columnas visibles y algo más
    const hay = [row.ip, row._name, row.dir === 'in' ? 'entrante' : 'saliente', row._rule, row.prefix, row.rule, row._protos.join(' '), Object.keys(r.ports).join(' '),
      String(r.count), row.first, row.last, shortDate(row.last), row._country, row._isp, row._org, row._asn ? `AS${row._asn}` : '', ab ? `${ab.score}% ${ab.reports} ${ab.usage ?? ''} ${ab.domain ?? ''}` : '',
      r.purpose, r.iface ?? '', Object.keys(r.peers).map((p) => `${p} ${hostName(hosts, p)}`).join(' '), banned.has(r.ip) ? 'bloqueada' : '', r.dismissed ? 'descartada' : ''].join(' ').toLowerCase();
    return { ...row, _hay: hay };
  });
  const terms = q.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const rows = terms.length ? view.filter((r) => terms.every((t) => r._hay.includes(t))) : view;

  const close = useCallback(() => setOpen(null), []);

  return (
    <div className="card">
      <div className="toolbar" style={{ marginBottom: 6 }}>
        <h3>Historial de IPs bloqueadas {data.following && <span className="live">● en vivo</span>}</h3>
        <input placeholder="Buscar en cualquier columna…" value={q} onChange={(e) => setQ(e.target.value)} />
        <Toggle on={onlyIn} set={(v) => { setOnlyIn(v); if (v) setOnlyOut(false); }} title="Solo entrantes">▼ Entrantes</Toggle>
        <Toggle on={onlyOut} set={(v) => { setOnlyOut(v); if (v) setOnlyIn(false); }} title="Solo salientes">▲ Salientes</Toggle>
        <Toggle on={hideLocal} set={setHideLocal}>Ocultar redes locales</Toggle>
        <Toggle on={hideAbuse} set={setHideAbuse}>Ocultar reglas AbuseIP</Toggle>
        <Toggle on={showDismissed} set={setShowDismissed}>Ver descartadas ({data.rows.filter((r) => r.dismissed).length})</Toggle>
        <span className="muted">{rows.length}/{data.rows.length}</span>
      </div>
      <div className="muted small" style={{ marginBottom: 8 }}>
        Se lee en vivo del log del firewall del router (no hace falta capturar nada) y se guarda siempre: una fila por IP y regla.
        ▼ = la IP externa intentó entrar · ▲ = un equipo de la red intentó salir hacia ella. País, ISP y organización desde ipwho.is; Abuse score desde AbuseIPDB (automático).
        El comentario es una estimación según el puerto, el protocolo y la regla. 🔎 abre el detalle e investiga la IP · ✔ descarta (falso positivo) · 🚫 bloquea en el router.
      </div>
      {(err || data.error) && <div className="error">{err || `Log del router: ${data.error}`}</div>}
      {missing.length > 0 && (
        <div className="warnbox">
          {missing.length} regla(s) drop de raw no registran en el log, así que sus bloqueos no aparecen aquí: {missing.map((r) => r.comment || r.id).join(' · ')}
          {!readOnly && <button className="primary" onClick={enableLog} disabled={busy}>{busy ? 'Activando…' : 'Activar registro'}</button>}
        </div>
      )}
      <DataTable rows={rows} rowKey={(r) => `${r.ip}|${r.rule}`} initial={{ key: 'last', dir: -1 }} empty="Aún no hay bloqueos registrados"
        rowClass={(r) => (banned.has(r.ip) ? 'banned-row' : '')}
        columns={[
          { key: 'last', label: 'Último', render: (r) => <span className="nowrap" title={`Primero: ${r.first}\nÚltimo: ${r.last}`}>{shortDate(r.last)}</span> },
          { key: 'ip', label: 'IP', render: (r) => <IpName value={r.ip} byIp={hosts.byIp} /> },
          { key: 'dir', label: '⇅', render: (r) => <DirIcon dir={r.dir} /> },
          { key: '_rule', label: 'Regla', render: (r) => <span title={`${r.rule} · prefijo ${r.prefix}`}>{r._rule}</span> },
          { key: '_protos', label: 'Proto', get: (r) => r._protos.join(','), render: (r) => <div className="protos" title={r._protos.join('\n')}>{r._protos.slice(0, 3).map((p) => <div key={p}>{shortProto(p)}</div>)}</div> },
          { key: '_ports', label: 'Puertos destino', get: (r) => topKeys(r.ports, 1)[0] ?? '', render: (r) => <div className="ports" title={sorted(r.ports).map(([k, v]) => `${k}: ${v}`).join('\n')}>{topKeys(r.ports, 6).map((p) => <div key={p}>{p}</div>)}{Object.keys(r.ports).length > 6 && <div className="muted">+{Object.keys(r.ports).length - 6} más…</div>}</div> },
          { key: 'count', label: 'Intentos' },
          { key: '_country', label: 'País' }, { key: '_isp', label: 'ISP', render: (r) => <Clip text={r._isp} /> },
          { key: '_org', label: 'Organización', render: (r) => <Clip text={r._org + (r._asn ? ` · AS${r._asn}` : '')} n={20} /> },
          { key: '_abuse', label: 'Abuse', render: (r) => (r._local ? null : <AbuseCell ab={lists.checks[r.ip]} lists={lists} pending />) },
          { key: 'purpose', label: 'Comentario (posible intención)', render: (r) => <span className="small purpose" title={r.purpose}>{r.purpose}</span> },
          { key: '_st', label: 'Estado', get: (r) => (banned.has(r.ip) ? 'banned' : r.dismissed ? 'descartada' : ''),
            render: (r) => <>{banned.has(r.ip) && <span className="banned-badge">Bloqueada</span>}{r.dismissed ? <span className="badge">Descartada</span> : null}</> },
          { key: '_a', label: '', sortable: false, render: (r) => <span className="actbtns">
            <button className="icon" title="Ver todo el detalle e investigar la IP" onClick={() => setOpen({ ip: r.ip, rule: r.rule })}>🔎</button>
            {!readOnly && <DismissButton row={r} onDone={load} />}
            {!readOnly && <BanButton ip={r.ip} banned={banned} local={r._local} icon />}</span> },
        ]} />
      {open && <DropDetail {...open} onChanged={load} hosts={hosts} lists={lists} geo={info.get(open.ip)} banned={banned} readOnly={readOnly} onClose={close} />}
    </div>
  );
}

const KV = ({ items }: { items: [string, React.ReactNode][] }) => (
  <dl className="kv">{items.filter(([, v]) => v !== undefined && v !== null && v !== '').map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl>
);
function Counts({ data, label, render }: { data?: Record<string, number>; label: string; render?: (k: string) => React.ReactNode }) {
  const e = sorted(data); const max = e[0]?.[1] ?? 1;
  if (!e.length) return <div className="muted small">Sin datos</div>;
  return <table className="counts"><thead><tr><th>{label}</th><th>Veces</th><th /></tr></thead><tbody>
    {e.map(([k, v]) => <tr key={k}><td>{render ? render(k) : k}</td><td>{v}</td><td><div className="minibar"><div style={{ width: `${(v / max) * 100}%` }} /></div></td></tr>)}
  </tbody></table>;
}

/** Popup con todo lo que se sabe de un bloqueo (IP + regla). */
function DropDetail({ ip, rule, hosts, lists, geo, banned, readOnly, onClose, onChanged }: {
  ip: string; rule: string; hosts: Hosts; lists: Lists; geo?: IpInfo; banned: Set<string>; readOnly: boolean; onClose: () => void; onChanged: () => void;
}) {
  const [d, setD] = useState<Detail>();
  const [err, setErr] = useState('');
  const [raw, setRaw] = useState(false);
  const [eq, setEq] = useState('');
  const [osint, setOsint] = useState<Osint>();
  const loadDetail = useCallback(() => api<Detail>(`/api/drops/detail?ip=${encodeURIComponent(ip)}&rule=${encodeURIComponent(rule)}`).then(setD).catch((e) => setErr(e.message)), [ip, rule]);
  useEffect(() => {
    loadDetail();
    const k = (e: KeyboardEvent) => e.key === 'Escape' && onClose();
    window.addEventListener('keydown', k); return () => window.removeEventListener('keydown', k);
  }, [loadDetail, onClose]);
  const macs = useMemo(() => [...new Set((d?.events ?? []).map((e) => e.srcMac).filter(Boolean) as string[])], [d]);
  const vendors = useMacInfo(macs);
  const r = d?.row;
  const ab = lists.checks[ip];
  const local = isPrivateIp(ip) || hosts.byIp.has(ip);
  const who = (addr: string, port?: string) => {
    const n = hostName(hosts, addr);
    return <span className="nowrap">{addr}{port ? <span className="muted">:{port}</span> : null}{n ? <span className="host-name"> {n}</span> : null}</span>;
  };
  const evs = (d?.events ?? []).filter((e) => !eq.trim() || `${e.time} ${e.msg} ${hostName(hosts, e.src)} ${hostName(hosts, e.dst)}`.toLowerCase().includes(eq.trim().toLowerCase()));
  const dur = r ? secs(r.first, r.last) : 0;

  return (
    <div className="modal-bg" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <div className="modal-head">
          <h2 style={{ margin: 0 }}>{r && <DirIcon dir={r.dir} />} {ip} {hostName(hosts, ip) && <span className="host-name">{hostName(hosts, ip)}</span>}
            {banned.has(ip) && <span className="banned-badge">Bloqueada</span>}</h2>
          <span className="spacer" />
          <span className="actbtns">
            {!readOnly && r && <DismissButton row={r} big onDone={() => { loadDetail(); onChanged(); }} />}
            {!readOnly && <BanButton ip={ip} banned={banned} local={local} />}
            <button onClick={onClose} title="Cerrar (Esc)">✕</button>
          </span>
        </div>
        {err && <div className="error">{err}</div>}
        {!r ? !err && <div className="muted">Cargando…</div> : <>
          <div className="purpose-box">{r.purpose}{r.dismissed ? <span className="badge" style={{ marginLeft: 8 }}>Descartada {new Date(r.dismissed).toLocaleString()}</span> : null}</div>
          {!local && <Investigation ip={ip} onData={setOsint} />}
          <AiExport text={buildAiReport(ip, d!, hosts, geo, ab, osint, local)} />
          <div className="grid2">
            <div className="card"><h3>Resumen del bloqueo</h3><KV items={[
              ['Sentido', r.dir === 'in' ? '▼ Entrante: la IP externa intentó entrar en tu red/router' : '▲ Saliente: un equipo de tu red intentó conectar con esta IP'],
              ['Intentos', r.count.toLocaleString()],
              ['Primer intento', r.first], ['Último intento', r.last],
              ['Periodo', fmtDur(dur)],
              ['Ritmo medio', dur > 60 ? `${(r.count / (dur / 3600)).toFixed(1)} intentos/hora` : ''],
              ['Interfaz de entrada', Object.keys(r.ifaces ?? {}).join(', ') || r.iface],
              ['Puertos destino distintos', Object.keys(r.ports).length],
              ['Equipos de la red implicados', Object.keys(r.peers).length],
              ['Eventos detallados', `${d!.events.length}${d!.events.length >= d!.maxEvents ? ` (se guardan los últimos ${d!.maxEvents} por bloqueo; el resto en los contadores)` : ''}`],
            ]} /></div>
            <div className="card"><h3>IP externa</h3>{local ? <div className="muted">IP de la red local</div> : <KV items={[
              ['País', geo?.country ? `${geo.flag ?? ''} ${geo.country}` : ''],
              ['Región / ciudad', [geo?.region, geo?.city].filter(Boolean).join(' · ')],
              ['ISP', geo?.isp], ['Organización', geo?.org], ['ASN', geo?.asn ? `AS${geo.asn}` : ''],
              ['Abuse score', ab ? <span className={'abuse ' + (ab.score >= lists.threshold ? 'bad' : ab.score ? 'warn' : 'ok')}>{ab.score}%</span> : lists.abuseEnabled ? 'pendiente' : 'sin clave de AbuseIPDB'],
              ['Reportes', ab?.reports], ['Tipo de uso', ab?.usage], ['Dominio', ab?.domain], ['ISP (AbuseIPDB)', ab?.isp],
              ['Último reporte', ab?.lastReported ? new Date(ab.lastReported).toLocaleString() : ''],
              ['En lista blanca', ab?.whitelisted ? 'sí' : ''],
              ['Comprobado', ab ? new Date(ab.checkedAt).toLocaleString() : ''],
              ['Enlaces', <><a href={`https://www.abuseipdb.com/check/${encodeURIComponent(ip)}`} target="_blank" rel="noreferrer">AbuseIPDB</a> · <a href={`https://ipinfo.io/${encodeURIComponent(ip)}`} target="_blank" rel="noreferrer">ipinfo</a> · <a href={`https://www.shodan.io/host/${encodeURIComponent(ip)}`} target="_blank" rel="noreferrer">Shodan</a></>],
            ]} />}</div>
            <div className="card"><h3>Regla del router</h3><KV items={[
              ['Comentario', r.ruleComment], ['Log-prefix', r.prefix], ['ID', r.rule],
              ...(d!.ruleProps ? Object.entries(d!.ruleProps).filter(([k]) => k !== 'comment' && k !== 'log-prefix').map(([k, v]) => [k, v] as [string, string]) : [['Estado', 'la regla ya no existe en el router'] as [string, string]]),
            ]} /></div>
            <div className="card"><h3>Equipos de la red implicados</h3>
              <Counts data={r.peers} label="IP" render={(p) => who(p)} /></div>
            <div className="card"><h3>Puertos destino</h3><Counts data={r.ports} label="Puerto" /></div>
            <div className="card"><h3>Protocolos</h3><Counts data={r.protos} label="Protocolo" />
              {r.srcPorts && Object.keys(r.srcPorts).length > 0 && <><h3>Puertos origen</h3><Counts data={r.srcPorts} label="Puerto" /></>}</div>
          </div>
          <div className="card">
            <div className="toolbar" style={{ marginBottom: 6 }}>
              <h3 style={{ margin: 0 }}>Eventos del log ({evs.length})</h3>
              <input placeholder="Filtrar eventos…" value={eq} onChange={(e) => setEq(e.target.value)} />
              <button className={'chip' + (raw ? ' on' : '')} onClick={() => setRaw(!raw)}>Línea original</button>
            </div>
            {d!.logErr && <div className="muted small">No se pudo leer el log actual del router: {d!.logErr}</div>}
            {d!.events.length === 0 && <div className="muted small">No hay eventos detallados: este bloqueo se registró antes de que se guardaran y el router ya no los tiene en su log. Solo quedan los contadores de arriba.</div>}
            {evs.length > 0 && <div className="tablewrap evwrap"><table className="events"><thead><tr>
              <th>Fecha</th><th>Cadena</th><th>Interfaz</th><th>MAC origen</th><th>Estado</th><th>Protocolo</th><th>Origen</th><th>Destino</th><th>NAT</th><th>Tamaño</th></tr></thead>
              <tbody>{evs.map((e, i) => <Fragment key={i}><tr>
                <td className="nowrap">{e.time}</td><td>{e.chain}</td>
                <td className="nowrap">{e.inIf}{e.outIf && !/unknown/.test(e.outIf) ? <span className="muted"> → {e.outIf}</span> : null}</td>
                <td className="nowrap">{e.srcMac ?? ''}{e.srcMac && (hostName(hosts, undefined, e.srcMac) || vendors.get(normMac(e.srcMac))?.vendor) ? <div className="muted small">{hostName(hosts, undefined, e.srcMac) || vendors.get(normMac(e.srcMac))?.vendor}</div> : null}</td>
                <td>{e.state ?? ''}</td>
                <td className="nowrap">{e.proto}{e.flags ? <span className="muted"> ({e.flags})</span> : null}</td>
                <td>{who(e.src, e.sport)}</td><td>{who(e.dst, e.dport)}</td>
                <td className="small">{e.nat ?? ''}</td><td>{e.len ? `${e.len} B` : ''}</td>
              </tr>{raw && <tr className="rawline"><td colSpan={10}><code>{e.msg}</code></td></tr>}</Fragment>)}</tbody></table></div>}
          </div>
        </>}
      </div>
    </div>
  );
}

/** Página «Dropped» (menú Listas): histórico permanente de IPs descartadas por las reglas drop de raw. */
export function DroppedPage({ readOnly }: { readOnly: boolean }) {
  return (
    <div>
      <h2>Dropped</h2>
      <DropHistory readOnly={readOnly} />
    </div>
  );
}

interface Osint {
  reverseDns: string[]; cloud: { provider: string; region?: string; service?: string }[];
  tls: { subject?: string; org?: string; issuer?: string; san: string[]; validFrom?: string; validTo?: string } | null;
  rdap: any; shodan: any;
}
interface Inv { ip: string; at: number; cached: boolean; osint: Osint }

/** Investigación de la IP pública con fuentes abiertas (DNS inverso, RDAP, Shodan, TLS, rangos de nubes). */
function Investigation({ ip, onData }: { ip: string; onData: (o: Osint | undefined) => void }) {
  const [inv, setInv] = useState<Inv>();
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const run = useCallback((refresh = false) => {
    setBusy(true); setErr('');
    api<Inv>('/api/investigate', { method: 'POST', body: { ip, refresh } })
      .then((x) => { setInv(x); onData(x.osint); }).catch((e) => setErr(e.message)).finally(() => setBusy(false));
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [ip]);
  useEffect(() => { run(false); }, [run]);

  const o = inv?.osint;
  const sh = o?.shodan && !o.shodan.error ? o.shodan : null;
  const rd = o?.rdap && !o.rdap.error ? o.rdap : null;
  return (
    <div className="card investigation">
      <div className="toolbar" style={{ marginBottom: 8 }}>
        <h3 style={{ margin: 0 }}>Investigación de la IP</h3>
        <span className="spacer" />
        {inv && <span className="muted small">{inv.cached ? 'guardada' : 'consultada'} {new Date(inv.at).toLocaleString()}</span>}
        <button onClick={() => run(true)} disabled={busy}>{busy ? 'Investigando…' : '↻ Repetir consulta'}</button>
      </div>
      {busy && !inv && <div className="muted">Consultando DNS inverso, registro RDAP, Shodan, certificado TLS y rangos de nubes…</div>}
      {err && <div className="error">{err}</div>}
      {o && <div className="grid3">
          <div><h4>Identidad</h4><KV items={[
            ['DNS inverso', o.reverseDns.join(', ') || 'sin registro PTR'],
            ['Nube / CDN', o.cloud.map((c) => [c.provider, c.region, c.service].filter(Boolean).join(' · ')).join(' | ')],
            ['Certificado TLS (443)', o.tls ? <>{o.tls.subject}{o.tls.org ? ` · ${o.tls.org}` : ''}</> : 'sin HTTPS'],
            ['Dominios del certificado', o.tls?.san.length ? o.tls.san.join(', ') : ''],
            ['Emisor', o.tls?.issuer], ['Válido hasta', o.tls?.validTo],
          ]} /></div>
          <div><h4>Registro (RDAP / whois)</h4>{rd ? <KV items={[
            ['Red', [rd.name, rd.handle].filter(Boolean).join(' · ')], ['Rango', rd.cidr || rd.range], ['País', rd.country],
            ['Titular', rd.registrant ? [rd.registrant.name, rd.registrant.address].filter(Boolean).join(' · ') : ''],
            ['Contacto de abuso', rd.abuse?.email ? <a href={`mailto:${rd.abuse.email}`}>{rd.abuse.email}</a> : rd.abuse?.name],
            ['Notas', rd.remarks?.join(' · ')], ['Fechas', rd.events?.join(' · ')],
          ]} /> : <div className="muted small">{o.rdap?.error ? `Error: ${o.rdap.error}` : 'Sin datos'}</div>}</div>
          <div><h4>Shodan (exposición)</h4>{sh ? <KV items={[
            ['Puertos abiertos', sh.ports?.join(', ')], ['Nombres', sh.hostnames?.join(', ')], ['Etiquetas', sh.tags?.join(', ')],
            ['Software', sh.cpes?.slice(0, 8).join(', ')], ['Vulnerabilidades', sh.vulns?.length ? <span className="abuse bad">{sh.vulns.slice(0, 12).join(', ')}{sh.vulns.length > 12 ? '…' : ''}</span> : ''],
          ]} /> : <div className="muted small">{o.shodan?.error ? `Error: ${o.shodan.error}` : 'Shodan no tiene datos de esta IP'}</div>}</div>
        </div>}
    </div>
  );
}

const AI_PROMPT = `Actúa como analista de seguridad de redes. Tengo un router MikroTik en casa / pequeña oficina y su firewall ha descartado tráfico con la IP pública que aparece abajo. Te paso todo lo que sé: el resumen del bloqueo, la regla que lo descartó, los equipos de mi red implicados, los datos de la IP (geolocalización, AbuseIPDB) y lo que devuelven fuentes abiertas (DNS inverso, RDAP/whois, Shodan, certificado TLS y rangos de nubes), además de una muestra de las líneas del log.

Investiga a fondo (busca en la web si puedes: el dominio del certificado, el ASN, el operador, reportes de abuso, campañas conocidas, a qué servicio o aplicación corresponde) y quédate con la explicación más probable. Devuélveme las conclusiones en español, concretas, con estas secciones:

VEREDICTO: Legítima, Sospechosa o Maliciosa, con tu nivel de confianza (alta, media o baja).
QUIÉN ES: operador, servicio o dominio concreto y ubicación.
QUÉ HA PASADO: qué intentaba ese tráfico (sentido, puertos, protocolo, regla) explicado en lenguaje claro y, si es saliente, qué equipo o aplicación de mi red lo ha provocado probablemente.
RIESGO: valoración breve.
RECOMENDACIÓN: qué hago (descartar como falso positivo, mantener el bloqueo, bloquear del todo, revisar un equipo, ajustar la regla…), con los pasos concretos si hay que cambiar algo en el MikroTik.
FUENTES: páginas o datos en los que te basas.

No inventes nada: si algo no se puede confirmar, dilo y explica qué dato me faltaría.`;

/** Texto con el prompt y todos los datos del bloqueo, para pegarlo en cualquier IA. */
function buildAiReport(ip: string, d: Detail, hosts: Hosts, geo: IpInfo | undefined, ab: Abuse | undefined, osint: Osint | undefined, local: boolean) {
  const r = d.row;
  const L: string[] = [AI_PROMPT, '', '=== DATOS ===', `IP investigada: ${ip}${local ? ' (de mi red local)' : ''}${hostName(hosts, ip) ? ` — ${hostName(hosts, ip)}` : ''}`, ''];
  const kv = (k: string, v: unknown) => { if (v !== undefined && v !== null && v !== '' && !(Array.isArray(v) && !v.length)) L.push(`- ${k}: ${Array.isArray(v) ? v.join(', ') : v}`); };
  const cnt = (o?: Record<string, number>, f: (k: string) => string = (k) => k) => sorted(o).slice(0, 25).map(([k, v]) => `${f(k)} (${v})`).join(', ');
  const dur = secs(r.first, r.last);

  L.push('## Bloqueo');
  kv('Sentido', r.dir === 'in' ? 'entrante (la IP externa intentó entrar en mi red/router)' : 'saliente (un equipo de mi red intentó conectar con la IP)');
  kv('Intentos', r.count); kv('Primero', r.first); kv('Último', r.last); kv('Periodo', fmtDur(dur));
  if (dur > 60) kv('Ritmo medio', `${(r.count / (dur / 3600)).toFixed(1)} intentos/hora`);
  kv('Interfaz', Object.keys(r.ifaces ?? {}).join(', ') || r.iface);
  kv('Puertos destino (veces)', cnt(r.ports)); kv('Puertos origen (veces)', cnt(r.srcPorts)); kv('Protocolos (veces)', cnt(r.protos));
  kv('Equipos de mi red implicados (veces)', cnt(r.peers, (p) => (hostName(hosts, p) ? `${p} "${hostName(hosts, p)}"` : p)));
  kv('Estimación automática de la intención', r.purpose);
  if (r.dismissed) kv('Estado', `descartada por mí como falso positivo el ${new Date(r.dismissed).toLocaleString()}`);

  L.push('', '## Regla del firewall que lo descartó');
  kv('Comentario', r.ruleComment); kv('Log-prefix', r.prefix);
  if (d.ruleProps) { for (const [k, v] of Object.entries(d.ruleProps)) if (k !== 'comment' && k !== 'log-prefix' && !k.startsWith('.')) kv(k, v); }
  else kv('Estado', 'la regla ya no existe en el router');

  if (!local) {
    L.push('', '## IP externa');
    kv('País', geo?.country); kv('Región / ciudad', [geo?.region, geo?.city].filter(Boolean).join(' · ')); kv('ISP', geo?.isp); kv('Organización', geo?.org); kv('ASN', geo?.asn ? `AS${geo.asn}` : '');
    if (ab) { kv('AbuseIPDB score', `${ab.score}%`); kv('Reportes AbuseIPDB', ab.reports); kv('Tipo de uso', ab.usage); kv('Dominio', ab.domain); kv('ISP (AbuseIPDB)', ab.isp); kv('Último reporte', ab.lastReported); if (ab.whitelisted) kv('En lista blanca de AbuseIPDB', 'sí'); }
    if (osint) {
      const o = osint; const rd = o.rdap && !o.rdap.error ? o.rdap : null; const sh = o.shodan && !o.shodan.error ? o.shodan : null;
      L.push('', '## Fuentes abiertas');
      kv('DNS inverso', o.reverseDns.join(', ') || 'sin registro PTR');
      kv('Nube / CDN', o.cloud.map((c) => [c.provider, c.region, c.service].filter(Boolean).join(' · ')).join(' | '));
      kv('Certificado TLS en 443', o.tls ? [o.tls.subject, o.tls.org].filter(Boolean).join(' · ') : 'no responde HTTPS');
      if (o.tls) { kv('Dominios del certificado', o.tls.san); kv('Emisor', o.tls.issuer); kv('Validez', [o.tls.validFrom, o.tls.validTo].filter(Boolean).join(' → ')); }
      if (rd) {
        kv('RDAP red', [rd.name, rd.handle].filter(Boolean).join(' · ')); kv('RDAP rango', rd.cidr || rd.range); kv('RDAP país', rd.country);
        kv('RDAP titular', rd.registrant ? [rd.registrant.name, rd.registrant.address].filter(Boolean).join(' · ') : '');
        kv('RDAP contacto de abuso', rd.abuse?.email || rd.abuse?.name); kv('RDAP notas', rd.remarks?.join(' · ')); kv('RDAP fechas', rd.events?.join(' · '));
      } else kv('RDAP', o.rdap?.error ? `error: ${o.rdap.error}` : 'sin datos');
      if (sh) { kv('Shodan puertos abiertos', sh.ports); kv('Shodan nombres', sh.hostnames); kv('Shodan etiquetas', sh.tags); kv('Shodan software', sh.cpes?.slice(0, 10)); kv('Shodan vulnerabilidades', sh.vulns?.slice(0, 20)); }
      else kv('Shodan', o.shodan?.error ? `error: ${o.shodan.error}` : 'sin datos de esta IP');
    } else L.push('', '(Los datos de fuentes abiertas aún no se habían cargado)');
  }

  const ev = d.events.slice(-30);
  if (ev.length) {
    L.push('', `## Muestra del log del router (últimos ${ev.length} de ${d.events.length} eventos guardados)`);
    for (const e of ev) {
      const sn = hostName(hosts, e.src), dn = hostName(hosts, e.dst);
      L.push(`${e.time} ${e.chain} in:${e.inIf}${e.outIf && !/unknown/.test(e.outIf) ? ` out:${e.outIf}` : ''} ${e.proto}${e.flags ? ` (${e.flags})` : ''}${e.state ? ` ${e.state}` : ''} ${e.src}${e.sport ? ':' + e.sport : ''}${sn ? ` "${sn}"` : ''} -> ${e.dst}${e.dport ? ':' + e.dport : ''}${dn ? ` "${dn}"` : ''}${e.nat ? ` NAT ${e.nat}` : ''}${e.len ? ` len ${e.len}` : ''}`);
    }
  }
  return L.join('\n');
}

async function copyText(t: string) {
  if (navigator.clipboard && window.isSecureContext) { await navigator.clipboard.writeText(t); return; }
  // http sin TLS: el portapapeles moderno no está disponible
  const ta = document.createElement('textarea'); ta.value = t; ta.style.position = 'fixed'; ta.style.opacity = '0';
  document.body.appendChild(ta); ta.select();
  try { if (!document.execCommand('copy')) throw new Error('copy'); } finally { ta.remove(); }
}

/** Bloque «Consultar con tu IA»: muestra el texto y lo copia al portapapeles. */
function AiExport({ text }: { text: string }) {
  const [show, setShow] = useState(false);
  const [msg, setMsg] = useState('');
  const copy = async () => {
    try { await copyText(text); setMsg('✔ Copiado: pégalo en tu IA'); } catch { setShow(true); setMsg('No se pudo copiar automáticamente: selecciona el texto y cópialo'); }
    setTimeout(() => setMsg(''), 4000);
  };
  return (
    <div className="card">
      <div className="toolbar" style={{ marginBottom: show ? 8 : 0 }}>
        <h3 style={{ margin: 0 }}>Consultar con tu IA</h3>
        <span className="muted small">Prompt + todos los datos de este bloqueo, listo para pegar en ChatGPT, Claude, Gemini…</span>
        <span className="spacer" />
        {msg && <span className="small">{msg}</span>}
        <button className={'chip' + (show ? ' on' : '')} onClick={() => setShow(!show)}>Ver texto</button>
        <button className="primary" onClick={copy}>📋 Copiar</button>
      </div>
      {show && <textarea className="ai-export" readOnly value={text} onFocus={(e) => e.currentTarget.select()} />}
    </div>
  );
}
