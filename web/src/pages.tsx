import { useEffect, useMemo, useRef, useState } from 'react';
import { api, fmtBits, fmtBytes, list, openWS } from './api';
import { DataTable } from './sort';
import { PALETTE, TrafficChart, type Dir, type Point } from './TrafficChart';
import { IfName, IpName, ifText, setIfAlias, useIfAliases } from './aliases';
import { isPrivateIp, useHosts, useIpInfo } from './lookup';
import { AbuseScore, IpListButtons, IpStatusBadge, useAbuse, useIpLists } from './iplists';

/** Botón para poner / quitar el alias de una interfaz (se guarda en la app, no en el router). */
function AliasButton({ name, aliases }: { name: string; aliases: Record<string, string> }) {
  const edit = async (e: React.MouseEvent) => {
    e.stopPropagation();
    const v = prompt(`Alias para «${name}» (vacío = quitar):`, aliases[name] ?? '');
    if (v === null) return;
    try { await setIfAlias(name, v); } catch (x: any) { alert(x.message); }
  };
  return <button className="alias-btn" onClick={edit} title="Editar alias">✎</button>;
}

const MAX_POINTS = 600; // 10 min a 1 muestra/s

export function Dashboard() {
  const [sys, setSys] = useState<any>();
  const [ifs, setIfs] = useState<any[]>([]);
  const [err, setErr] = useState('');
  const aliases = useIfAliases();
  useEffect(() => {
    const load = () => Promise.all([api('/api/system'), api('/api/interfaces/stats')])
      .then(([s, i]) => { setSys(s); setIfs(i); setErr(''); }).catch((e) => setErr(e.message));
    load(); const t = setInterval(load, 3000); return () => clearInterval(t);
  }, []);
  const r = sys?.resource;
  const memUsed = r ? 100 - (Number(r['free-memory']) / Number(r['total-memory'])) * 100 : 0;
  return (
    <div>
      <h2>Resumen {sys?.identity && <span className="muted">· {sys.identity}</span>}</h2>
      {err && <div className="error">{err}</div>}
      {r && <div className="cards">
        <Stat label="Modelo" value={r['board-name']} sub={`RouterOS ${r.version}`} />
        <Stat label="Uptime" value={r.uptime} sub={r['architecture-name']} />
        <Stat label="CPU" value={`${r['cpu-load']}%`} sub={`${r['cpu-count']} núcleo(s) · ${r['cpu-frequency']} MHz`} bar={Number(r['cpu-load'])} />
        <Stat label="Memoria" value={`${memUsed.toFixed(0)}%`} sub={`${fmtBytes(Number(r['total-memory']) - Number(r['free-memory']))} / ${fmtBytes(Number(r['total-memory']))}`} bar={memUsed} />
        <Stat label="Disco" value={fmtBytes(Number(r['free-hdd-space']))} sub={`libre de ${fmtBytes(Number(r['total-hdd-space']))}`} />
      </div>}
      <h3>Interfaces</h3>
      <DataTable rows={ifs.map((i) => ({ ...i, _state: i.disabled === 'true' ? 'deshabilitada' : i.running === 'true' ? 'activa' : 'sin enlace', _err: Number(i['rx-error']) + Number(i['tx-error']) }))}
        rowKey={(i) => i.name} rowClass={(i) => (i.disabled === 'true' ? 'off' : '')}
        columns={[
          { key: 'name', label: 'Nombre' },
          { key: '_alias', label: 'Alias', get: (i) => aliases[i.name] ?? '', render: (i) => <>{aliases[i.name] ?? <span className="muted">—</span>} <AliasButton name={i.name} aliases={aliases} /></> },
          { key: 'type', label: 'Tipo' },
          { key: '_state', label: 'Estado', render: (i) => <><span className={'dot ' + (i.running === 'true' ? 'on' : 'down')} />{i._state}</> },
          { key: 'rx-byte', label: 'RX', render: (i) => fmtBytes(Number(i['rx-byte'])) },
          { key: 'tx-byte', label: 'TX', render: (i) => fmtBytes(Number(i['tx-byte'])) },
          { key: '_err', label: 'Errores' },
        ]} />
    </div>
  );
}

const Stat = ({ label, value, sub, bar }: { label: string; value: string; sub?: string; bar?: number }) => (
  <div className="card stat"><div className="muted">{label}</div><div className="big">{value}</div>
    {bar !== undefined && <div className="bar"><div style={{ width: `${Math.min(100, bar)}%` }} className={bar > 85 ? 'hot' : ''} /></div>}
    <div className="muted small">{sub}</div></div>
);

export function Traffic() {
  const [ifs, setIfs] = useState<any[]>([]);
  const [sel, setSel] = useState<string[]>([]);
  const [points, setPoints] = useState<Point[]>([]);
  const [dir, setDir] = useState<Dir>('both');
  const [win, setWin] = useState(180);
  const [err, setErr] = useState('');
  const aliases = useIfAliases();
  const ws = useRef<ReturnType<typeof openWS> | undefined>(undefined);
  const subscribed = useRef(new Set<string>());
  const latest = useRef<Record<string, { t: number; rx: number; tx: number }>>({});
  const selRef = useRef<string[]>([]);
  selRef.current = sel;

  useEffect(() => {
    list('interfaces').then((r) => {
      setIfs(r);
      // por defecto: todas las interfaces activas
      setSel(r.filter((i) => i.running === 'true' && i.disabled !== 'true').map((i) => i.name));
    }).catch((e) => setErr(e.message));
    ws.current = openWS((m) => {
      if (m.error) return setErr(m.error);
      if (!m.data) return;
      latest.current[String(m.id ?? '').replace('traffic:', '')] = { t: Date.now(), rx: Number(m.data.rx) || 0, tx: Number(m.data.tx) || 0 };
    });
    // una muestra por segundo con el último valor de cada interfaz seleccionada
    const tick = setInterval(() => {
      const t = Date.now(); const v: Point['v'] = {};
      for (const n of selRef.current) { const l = latest.current[n]; if (l && t - l.t < 4000) v[n] = [l.rx, l.tx]; }
      setPoints((p) => { const n = [...p, { t, v }]; return n.length > MAX_POINTS ? n.slice(-MAX_POINTS) : n; });
    }, 1000);
    return () => { clearInterval(tick); ws.current?.close(); };
  }, []);

  useEffect(() => {
    for (const i of sel) if (!subscribed.current.has(i)) { ws.current?.send({ type: 'traffic', interface: i }); subscribed.current.add(i); }
    for (const i of [...subscribed.current]) if (!sel.includes(i)) { ws.current?.send({ type: 'stop', id: `traffic:${i}` }); subscribed.current.delete(i); delete latest.current[i]; }
  }, [sel]);

  const colors = useMemo(() => Object.fromEntries(ifs.map((i, n) => [i.name, PALETTE[n % PALETTE.length]])), [ifs]);
  const peaks = useMemo(() => {
    const m: Record<string, [number, number]> = {};
    for (const p of points) for (const [k, v] of Object.entries(p.v)) if (v) { const o = m[k] ?? [0, 0]; m[k] = [Math.max(o[0], v[0]), Math.max(o[1], v[1])]; }
    return m;
  }, [points]);
  const lastPt = points[points.length - 1];
  const toggle = (i: string) => setSel((s) => (s.includes(i) ? s.filter((x) => x !== i) : [...s, i]));
  const activeNames = ifs.filter((i) => i.running === 'true' && i.disabled !== 'true').map((i) => i.name);
  const same = (a: string[], b: string[]) => a.length === b.length && a.every((x) => b.includes(x));
  const preset = sel.length === 0 ? 'none' : same(sel, activeNames) ? 'active' : same(sel, ifs.map((i) => i.name)) ? 'all' : '';
  const labels = useMemo(() => Object.fromEntries(ifs.map((i) => [i.name, ifText(aliases, i.name)])), [ifs, aliases]);

  const rows = ifs.map((i) => ({
    ...i, _on: sel.includes(i.name), _rx: lastPt?.v[i.name]?.[0], _tx: lastPt?.v[i.name]?.[1],
    _prx: peaks[i.name]?.[0], _ptx: peaks[i.name]?.[1],
    _state: i.disabled === 'true' ? 'deshabilitada' : i.running === 'true' ? 'activa' : 'sin enlace',
  }));
  const bits = (v?: number) => (v === undefined ? '' : fmtBits(v));

  return (
    <div>
      <div className="toolbar">
        <h2>Tráfico en tiempo real</h2>
        <div className="seg">{([['both', '▼▲ RX+TX'], ['rx', '▼ RX'], ['tx', '▲ TX']] as [Dir, string][]).map(([d, l]) => <button key={d} className={dir === d ? 'on' : ''} onClick={() => setDir(d)}>{l}</button>)}</div>
        <div className="seg">{[[60, '1 min'], [180, '3 min'], [600, '10 min']].map(([s, l]) => <button key={s} className={win === s ? 'on' : ''} onClick={() => setWin(s as number)}>{l}</button>)}</div>
        <div className="seg">
          <button className={preset === 'active' ? 'on' : ''} onClick={() => setSel(activeNames)}>Solo activas</button>
          <button className={preset === 'all' ? 'on' : ''} onClick={() => setSel(ifs.map((i) => i.name))}>Todas</button>
          <button className={preset === 'none' ? 'on' : ''} onClick={() => setSel([])}>Ninguna</button>
        </div>
      </div>
      {err && <div className="error">{err}</div>}
      <div className="card"><TrafficChart points={points} series={sel} colors={colors} labels={labels} dir={dir} windowSec={win} />
        {dir === 'both' && <div className="muted small">Línea continua = RX (descarga) · línea discontinua = TX (subida)</div>}</div>
      <DataTable rows={rows} rowKey={(i) => i.name} rowClass={(i) => (i._on ? '' : 'off')} empty="Cargando interfaces…"
        columns={[
          { key: '_on', label: 'Ver', render: (i) => <input type="checkbox" checked={i._on} onChange={() => toggle(i.name)} /> },
          { key: 'name', label: 'Interfaz', get: (i) => labels[i.name], render: (i) => <><span className="sw" style={{ background: colors[i.name] }} /><IfName name={i.name} aliases={aliases} /> <AliasButton name={i.name} aliases={aliases} /></> },
          { key: 'type', label: 'Tipo' }, { key: '_state', label: 'Estado', render: (i) => <><span className={'dot ' + (i.running === 'true' ? 'on' : 'down')} />{i._state}</> },
          { key: '_rx', label: '▼ RX', render: (i) => <span className="rx">{bits(i._rx)}</span> },
          { key: '_tx', label: '▲ TX', render: (i) => <span className="tx">{bits(i._tx)}</span> },
          { key: '_prx', label: 'Pico ▼', render: (i) => bits(i._prx) }, { key: '_ptx', label: 'Pico ▲', render: (i) => bits(i._ptx) },
        ]} />
    </div>
  );
}

interface TorchRow { src: string; dst: string; proto: string; sport?: string; dport?: string; tx: number; rx: number; }
interface IpSummary { ip: string; conns: number; peers: number; bits: number }

/** Resumen por IP de todas las conexiones vistas durante la sesión de Torch. */
function summarize(seen: Map<string, TorchRow & { peak: number }>, n = 25): IpSummary[] {
  const m = new Map<string, { conns: number; peers: Set<string>; bits: number }>();
  for (const c of seen.values()) {
    for (const [ip, peer] of [[c.src, c.dst], [c.dst, c.src]]) {
      if (!ip) continue;
      const o = m.get(ip) ?? { conns: 0, peers: new Set<string>(), bits: 0 };
      o.conns++; if (peer) o.peers.add(peer); o.bits += c.peak;
      m.set(ip, o);
    }
  }
  return [...m].map(([ip, o]) => ({ ip, conns: o.conns, peers: o.peers.size, bits: o.bits }))
    .sort((a, b) => b.conns - a.conns || b.bits - a.bits).slice(0, n);
}

function TorchSummary({ rows, byIp }: { rows: IpSummary[]; byIp: ReturnType<typeof useHosts>['byIp'] }) {
  const pub = useMemo(() => rows.map((r) => r.ip).filter((ip) => !isPrivateIp(ip) && !byIp.has(ip)), [rows, byIp]);
  const info = useIpInfo(pub);
  const lists = useIpLists();
  useAbuse(pub);
  const data = rows.map((r) => {
    const g = info.get(r.ip);
    const local = isPrivateIp(r.ip) || byIp.has(r.ip);
    return {
      ...r,
      _country: local ? 'red local' : !g ? '…' : g.country ? `${g.flag ?? ''} ${g.country}` : 'sin datos',
      _isp: local ? '' : g?.isp ?? '', _org: local ? '' : g?.org ?? '', _asn: g?.asn,
    };
  });
  return (
    <div className="card">
      <h3 style={{ marginTop: 0 }}>IPs con más conexiones</h3>
      <div className="muted small" style={{ marginBottom: 8 }}>
        Conexiones distintas (origen, destino, protocolo y puertos) vistas mientras Torch estaba en marcha. País, ISP y organización desde ipwho.is; Abuse Confidence Score desde AbuseIPDB (solo IPs públicas).
      </div>
      <DataTable rows={data} rowKey={(r) => r.ip} initial={{ key: 'conns', dir: -1 }} empty="Sin datos"
        columns={[
          { key: 'ip', label: 'IP', render: (r) => <IpName value={r.ip} byIp={byIp} /> },
          { key: 'conns', label: 'Conexiones' }, { key: 'peers', label: 'IPs distintas' },
          { key: 'bits', label: 'Tráfico (suma de picos)', render: (r) => fmtBits(r.bits) },
          { key: '_country', label: 'País' }, { key: '_isp', label: 'ISP' },
          { key: '_org', label: 'Organización', render: (r) => <>{r._org}{r._asn ? <span className="muted small"> AS{r._asn}</span> : null}</> },
          { key: '_abuse', label: 'Abuse score', get: (r) => (lists.entries[r.ip]?.abuse ?? lists.checks[r.ip])?.score, render: (r) => (pub.includes(r.ip) ? <AbuseScore ip={r.ip} lists={lists} pending /> : null) },
          { key: '_st', label: 'Estado', get: (r) => lists.entries[r.ip]?.status ?? '', render: (r) => <IpStatusBadge ip={r.ip} lists={lists} showScore={false} /> },
          { key: '_a', label: '', sortable: false, render: (r) => <IpListButtons ip={r.ip} lists={lists} /> },
        ]} rowClass={(r) => (lists.entries[r.ip] ? `st-row-${lists.entries[r.ip].status}` : '')} />
    </div>
  );
}

export function Torch({ readOnlyApp, onGoto }: { readOnlyApp: boolean; onGoto: (path: string) => void }) {
  const [ifaces, setIfaces] = useState<string[]>([]);
  const [iface, setIface] = useState('');
  const [f, setF] = useState({ src: '', dst: '', port: 'any', proto: 'any' });
  const [text, setText] = useState('');
  const [running, setRunning] = useState(false);
  const [rows, setRows] = useState<TorchRow[]>([]);
  const [summary, setSummary] = useState<IpSummary[] | null>(null);
  const [err, setErr] = useState('');
  const [msg, setMsg] = useState('');
  const ws = useRef<ReturnType<typeof openWS> | undefined>(undefined);
  const seen = useRef(new Map<string, TorchRow & { peak: number }>());
  const aliases = useIfAliases();
  const hosts = useHosts(true);

  useEffect(() => {
    list('interfaces').then((r) => { setIfaces(r.map((i) => i.name)); setIface(r[0]?.name ?? ''); }).catch((e) => setErr(e.message));
    ws.current = openWS((m) => {
      if (m.error) { setErr(m.error); setRunning(false); return; }
      if (m.id === 'torch' && m.data) {
        const data = m.data as TorchRow[];
        for (const r of data) {
          const k = `${r.src}|${r.dst}|${r.proto}|${r.sport ?? ''}|${r.dport ?? ''}`;
          const o = seen.current.get(k);
          const tot = (r.rx || 0) + (r.tx || 0);
          if (!o || tot > o.peak) seen.current.set(k, { ...r, peak: Math.max(tot, o?.peak ?? 0) });
        }
        setRows(data);
      }
    });
    return () => ws.current?.close();
  }, []);

  const start = () => {
    setErr(''); setSummary(null); seen.current.clear();
    ws.current?.send({ type: 'torch', interface: iface, ...f }); setRunning(true);
  };
  const stop = () => {
    ws.current?.send({ type: 'stop', id: 'torch' }); setRunning(false);
    setSummary(summarize(seen.current));
  };

  const shown = useMemo(() => {
    const q = text.trim().toLowerCase();
    const al = (ip: string) => hosts.byIp.get(ip)?.alias ?? '';
    return rows.filter((r) => !q || [...Object.values(r), al(r.src), al(r.dst)].some((v) => String(v).toLowerCase().includes(q)));
  }, [rows, text, hosts]);

  const block = async (ip: string) => {
    if (!confirm(`Añadir ${ip} a la lista "blocked" durante 1 día?\n\nNecesitas una regla DROP que use esa lista (Firewall → FW rules) para que bloquee de verdad.`)) return;
    try { await api('/api/r/address-list', { method: 'POST', body: { list: 'blocked', address: ip, timeout: '1d', comment: 'bloqueado desde la app' } }); setMsg(`${ip} añadida a "blocked"`); }
    catch (e: any) { setErr(e.message); }
  };

  return (
    <div>
      <h2>Análisis de tráfico (Torch)</h2>
      {err && <div className="error">{err}</div>}{msg && <div className="ok">{msg}</div>}
      <div className="card form"><div className="grid">
        <label>Interfaz<select value={iface} onChange={(e) => setIface(e.target.value)}>{ifaces.map((i) => <option key={i} value={i}>{ifText(aliases, i)}</option>)}</select></label>
        <label>Origen<input placeholder="0.0.0.0/0" value={f.src} onChange={(e) => setF({ ...f, src: e.target.value })} /></label>
        <label>Destino<input placeholder="0.0.0.0/0" value={f.dst} onChange={(e) => setF({ ...f, dst: e.target.value })} /></label>
        <label>Puerto<input value={f.port} onChange={(e) => setF({ ...f, port: e.target.value })} /></label>
        <label>Protocolo<input value={f.proto} onChange={(e) => setF({ ...f, proto: e.target.value })} /></label>
      </div>
        <div className="actions">{running ? <button className="danger" onClick={stop}>■ Parar</button> : <button className="primary" onClick={start} disabled={!iface}>▶ Iniciar</button>}
          <input placeholder="Filtrar resultados…" value={text} onChange={(e) => setText(e.target.value)} />
          <button onClick={() => onGoto('/firewall/fw-filter')}>Ir a reglas</button></div></div>
      {!running && summary && <TorchSummary rows={summary} byIp={hosts.byIp} />}
      {!running && summary && <h3>Últimas conexiones capturadas</h3>}
      <DataTable rows={shown.slice(0, 200)} initial={{ key: '_tot', dir: -1 }} empty={running ? 'Esperando datos…' : 'Pulsa Iniciar'}
        columns={[
          { key: 'src', label: 'Origen', render: (r) => <IpName value={r.src} byIp={hosts.byIp} /> },
          { key: 'dst', label: 'Destino', render: (r) => <IpName value={r.dst} byIp={hosts.byIp} /> },
          { key: 'proto', label: 'Proto' },
          { key: 'dport', label: 'Puertos', render: (r) => <>{r.sport ?? ''}{r.sport && r.dport ? ' → ' : ''}{r.dport ?? ''}</> },
          { key: 'rx', label: 'RX', render: (r) => fmtBits(r.rx) }, { key: 'tx', label: 'TX', render: (r) => fmtBits(r.tx) },
          { key: '_tot', label: 'Total', get: (r) => r.rx + r.tx, render: (r) => fmtBits(r.rx + r.tx) },
          { key: '_a', label: '', sortable: false, render: (r) => (!readOnlyApp && r.src ? <><button onClick={() => block(r.src)} title="Bloquear origen">Bloq. origen</button><button onClick={() => block(r.dst)} title="Bloquear destino">Bloq. destino</button></> : null) },
        ]} />
    </div>
  );
}
