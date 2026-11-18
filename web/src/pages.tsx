import { useEffect, useMemo, useRef, useState } from 'react';
import { api, fmtBits, fmtBytes, list, openWS } from './api';
import { Chart } from './Chart';

const MAX = 180; // puntos en la gráfica (~3 min)

export function Dashboard() {
  const [sys, setSys] = useState<any>();
  const [ifs, setIfs] = useState<any[]>([]);
  const [err, setErr] = useState('');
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
      <div className="tablewrap"><table>
        <thead><tr><th>Nombre</th><th>Tipo</th><th>Estado</th><th>RX</th><th>TX</th><th>Errores</th></tr></thead>
        <tbody>{ifs.map((i) => (
          <tr key={i.name} className={i.disabled === 'true' ? 'off' : ''}>
            <td>{i.name}</td><td>{i.type}</td>
            <td><span className={'dot ' + (i.running === 'true' ? 'on' : 'down')} />{i.disabled === 'true' ? 'deshabilitada' : i.running === 'true' ? 'activa' : 'sin enlace'}</td>
            <td>{fmtBytes(Number(i['rx-byte']))}</td><td>{fmtBytes(Number(i['tx-byte']))}</td><td>{Number(i['rx-error']) + Number(i['tx-error'])}</td>
          </tr>))}</tbody>
      </table></div>
    </div>
  );
}

const Stat = ({ label, value, sub, bar }: { label: string; value: string; sub?: string; bar?: number }) => (
  <div className="card stat"><div className="muted">{label}</div><div className="big">{value}</div>
    {bar !== undefined && <div className="bar"><div style={{ width: `${Math.min(100, bar)}%` }} className={bar > 85 ? 'hot' : ''} /></div>}
    <div className="muted small">{sub}</div></div>
);

export function Traffic() {
  const [ifaces, setIfaces] = useState<string[]>([]);
  const [sel, setSel] = useState<string[]>([]);
  const [series, setSeries] = useState<Record<string, number[][]>>({}); // iface -> [t, rx, tx]
  const [err, setErr] = useState('');
  const ws = useRef<ReturnType<typeof openWS> | undefined>(undefined);
  const subscribed = useRef(new Set<string>());

  useEffect(() => {
    list('interfaces').then((r) => {
      const names = r.map((i) => i.name);
      setIfaces(names);
      const first = r.find((i) => i.running === 'true' && i.type === 'ether') ?? r[0];
      if (first) setSel([first.name]);
    }).catch((e) => setErr(e.message));
    ws.current = openWS((m) => {
      if (m.error) return setErr(m.error);
      const iface = String(m.id ?? '').replace('traffic:', '');
      if (!m.data) return;
      setSeries((prev) => {
        const s = prev[iface] ?? [[], [], []];
        const push = (a: number[], v: number) => { const n = [...a, v]; return n.length > MAX ? n.slice(-MAX) : n; };
        return { ...prev, [iface]: [push(s[0], m.data.t / 1000), push(s[1], m.data.rx), push(s[2], m.data.tx)] };
      });
    });
    return () => ws.current?.close();
  }, []);

  useEffect(() => {
    for (const i of sel) if (!subscribed.current.has(i)) { ws.current?.send({ type: 'traffic', interface: i }); subscribed.current.add(i); }
    for (const i of [...subscribed.current]) if (!sel.includes(i)) { ws.current?.send({ type: 'stop', id: `traffic:${i}` }); subscribed.current.delete(i); }
  }, [sel]);

  const toggle = (i: string) => setSel((s) => (s.includes(i) ? s.filter((x) => x !== i) : [...s, i]));
  const labels = useMemo(() => ['RX', 'TX'], []);
  return (
    <div>
      <h2>Tráfico en tiempo real</h2>
      {err && <div className="error">{err}</div>}
      <div className="chips">{ifaces.map((i) => <button key={i} className={sel.includes(i) ? 'chip on' : 'chip'} onClick={() => toggle(i)}>{i}</button>)}</div>
      {sel.map((i) => {
        const s = series[i] ?? [[], [], []];
        const last = (a: number[]) => a[a.length - 1] ?? 0;
        return (
          <div className="card" key={i}>
            <div className="toolbar"><h3>{i}</h3>
              <span className="rx">▼ {fmtBits(last(s[1]))}</span><span className="tx">▲ {fmtBits(last(s[2]))}</span>
              <span className="muted">pico ▼ {fmtBits(Math.max(0, ...s[1]))} ▲ {fmtBits(Math.max(0, ...s[2]))}</span></div>
            <Chart data={s} labels={labels} />
          </div>);
      })}
    </div>
  );
}

interface TorchRow { src: string; dst: string; proto: string; sport?: string; dport?: string; tx: number; rx: number; }

export function Torch({ readOnlyApp, onGoto }: { readOnlyApp: boolean; onGoto: (path: string) => void }) {
  const [ifaces, setIfaces] = useState<string[]>([]);
  const [iface, setIface] = useState('');
  const [f, setF] = useState({ src: '', dst: '', port: 'any', proto: 'any' });
  const [text, setText] = useState('');
  const [running, setRunning] = useState(false);
  const [rows, setRows] = useState<TorchRow[]>([]);
  const [err, setErr] = useState('');
  const [msg, setMsg] = useState('');
  const ws = useRef<ReturnType<typeof openWS> | undefined>(undefined);

  useEffect(() => {
    list('interfaces').then((r) => { setIfaces(r.map((i) => i.name)); setIface(r[0]?.name ?? ''); }).catch((e) => setErr(e.message));
    ws.current = openWS((m) => {
      if (m.error) { setErr(m.error); setRunning(false); return; }
      if (m.id === 'torch' && m.data) setRows(m.data as TorchRow[]);
    });
    return () => ws.current?.close();
  }, []);

  const start = () => { setErr(''); ws.current?.send({ type: 'torch', interface: iface, ...f }); setRunning(true); };
  const stop = () => { ws.current?.send({ type: 'stop', id: 'torch' }); setRunning(false); };

  const shown = useMemo(() => {
    const q = text.trim().toLowerCase();
    return rows.filter((r) => !q || Object.values(r).some((v) => String(v).toLowerCase().includes(q)))
      .sort((a, b) => b.rx + b.tx - (a.rx + a.tx));
  }, [rows, text]);

  const block = async (ip: string) => {
    if (!confirm(`Añadir ${ip} a la lista "blocked" durante 1 día?\n\nNecesitas una regla DROP que use esa lista (Firewall → Filter) para que bloquee de verdad.`)) return;
    try { await api('/api/r/address-list', { method: 'POST', body: { list: 'blocked', address: ip, timeout: '1d', comment: 'bloqueado desde la app' } }); setMsg(`${ip} añadida a "blocked"`); }
    catch (e: any) { setErr(e.message); }
  };

  return (
    <div>
      <h2>Análisis de tráfico (Torch)</h2>
      {err && <div className="error">{err}</div>}{msg && <div className="ok">{msg}</div>}
      <div className="card form"><div className="grid">
        <label>Interfaz<select value={iface} onChange={(e) => setIface(e.target.value)}>{ifaces.map((i) => <option key={i}>{i}</option>)}</select></label>
        <label>Origen<input placeholder="0.0.0.0/0" value={f.src} onChange={(e) => setF({ ...f, src: e.target.value })} /></label>
        <label>Destino<input placeholder="0.0.0.0/0" value={f.dst} onChange={(e) => setF({ ...f, dst: e.target.value })} /></label>
        <label>Puerto<input value={f.port} onChange={(e) => setF({ ...f, port: e.target.value })} /></label>
        <label>Protocolo<input value={f.proto} onChange={(e) => setF({ ...f, proto: e.target.value })} /></label>
      </div>
        <div className="actions">{running ? <button className="danger" onClick={stop}>■ Parar</button> : <button className="primary" onClick={start} disabled={!iface}>▶ Iniciar</button>}
          <input placeholder="Filtrar resultados…" value={text} onChange={(e) => setText(e.target.value)} />
          <button onClick={() => onGoto('/firewall/fw-filter')}>Ir a reglas</button></div></div>
      <div className="tablewrap"><table>
        <thead><tr><th>Origen</th><th>Destino</th><th>Proto</th><th>Puertos</th><th>RX</th><th>TX</th><th /></tr></thead>
        <tbody>{shown.slice(0, 200).map((r, i) => (
          <tr key={i}><td>{r.src}</td><td>{r.dst}</td><td>{r.proto}</td><td>{r.sport ?? ''}{r.sport && r.dport ? ' → ' : ''}{r.dport ?? ''}</td>
            <td>{fmtBits(r.rx)}</td><td>{fmtBits(r.tx)}</td>
            <td>{!readOnlyApp && r.src && <><button onClick={() => block(r.src)} title="Bloquear origen">Bloq. origen</button><button onClick={() => block(r.dst)} title="Bloquear destino">Bloq. destino</button></>}</td></tr>))}
          {shown.length === 0 && <tr><td colSpan={7} className="muted">{running ? 'Esperando datos…' : 'Pulsa Iniciar'}</td></tr>}</tbody>
      </table></div>
    </div>
  );
}
