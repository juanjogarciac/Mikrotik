import { useCallback, useEffect, useState } from 'react';
import { api } from './api';

/** Escaneo de puertos TCP de los equipos activos de la LAN (lo hace el servidor de la app). */
export interface Open { port: number; service?: string }
export interface HostResult { ip: string; host?: string; ports: Open[]; scannedAt: number; partial?: boolean }
interface Job { running: boolean; mode: 'quick' | 'full'; startedAt: number; finishedAt?: number; hosts: string[]; doneHosts: number; checked: number; total: number; error?: string; stopped?: boolean }

export const portsText = (r?: HostResult) => (r ? r.ports.map((p) => (p.service ? `${p.port}(${p.service})` : String(p.port))).join(', ') : '');

export function usePortScan(enabled = true) {
  const [job, setJob] = useState<Job | null>(null);
  const [results, setResults] = useState<Record<string, HostResult>>({});
  const [err, setErr] = useState('');
  const load = useCallback(() => api<{ job: Job | null; results: Record<string, HostResult> }>('/api/portscan')
    .then((r) => { setJob(r.job); setResults(r.results); }).catch(() => {}), []);
  useEffect(() => { if (enabled) load(); }, [load, enabled]);
  useEffect(() => {
    if (!job?.running) return;
    const t = setInterval(load, 1500);
    return () => clearInterval(t);
  }, [job?.running, load]);
  const start = async (mode: 'quick' | 'full') => {
    setErr('');
    try { const r = await api<{ job: Job }>('/api/portscan/start', { method: 'POST', body: { mode } }); setJob(r.job); }
    catch (e: any) { setErr(e.message); }
  };
  const stop = () => api('/api/portscan/stop', { method: 'POST' }).then(load).catch((e) => setErr(e.message));
  return { job, results, err, start, stop };
}

const dur = (ms: number) => { const s = Math.round(ms / 1000); return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${s % 60}s`; };

export function PortScanBar({ scan }: { scan: ReturnType<typeof usePortScan> }) {
  const [mode, setMode] = useState<'quick' | 'full'>('full');
  const { job, err } = scan;
  const pct = job ? Math.floor((job.checked / Math.max(1, job.total)) * 100) : 0;
  const elapsed = job ? (job.finishedAt ?? Date.now()) - job.startedAt : 0;
  const eta = job?.running && job.checked > 0 ? ((job.total - job.checked) * elapsed) / job.checked : 0;
  return (
    <div className="card">
      <div className="toolbar" style={{ marginBottom: 0 }}>
        {job?.running
          ? <button className="danger rec" onClick={scan.stop}>■ Parar escaneo</button>
          : <>
            <div className="seg">
              <button className={mode === 'full' ? 'on' : ''} onClick={() => setMode('full')} title="Puertos 1-65535">Todos los puertos</button>
              <button className={mode === 'quick' ? 'on' : ''} onClick={() => setMode('quick')} title="1-1024 y puertos habituales">Rápido</button>
            </div>
            <button className="primary" onClick={() => scan.start(mode)}>🔎 Escanear puertos de los equipos activos</button>
          </>}
        {job?.running && <span className="muted">
          {job.doneHosts}/{job.hosts.length} equipos · {pct}% · {dur(elapsed)}{eta ? ` · quedan ~${dur(eta)}` : ''}
          <span className="bar" style={{ display: 'inline-block', width: 160, verticalAlign: 'middle', margin: '0 0 0 10px' }}><div style={{ width: `${pct}%` }} /></span>
        </span>}
        {job && !job.running && job.finishedAt && <span className="muted small">
          Último escaneo ({job.mode === 'full' ? 'todos los puertos' : 'rápido'}): {new Date(job.finishedAt).toLocaleString()} · {job.hosts.length} equipos · {dur(job.finishedAt - job.startedAt)}{job.stopped ? ' · detenido (resultados parciales)' : ''}
        </span>}
      </div>
      <div className="muted small" style={{ marginTop: 8 }}>
        Escaneo TCP desde el servidor de la app a las IPs con lease activo (bound). No incluye UDP. Los equipos con cortafuegos que descarta paquetes tardan más.
      </div>
      {(err || job?.error) && <div className="error" style={{ marginTop: 8 }}>{err || job?.error}</div>}
    </div>
  );
}
