import { useEffect, useMemo, useRef, useState } from 'react';
import { fmtBits } from './api';

/** Gráfica SVG propia (sin librerías): varias series, una por interfaz, cada una de su color. */
export interface Point { t: number; v: Record<string, [number, number] | undefined> } // v[iface] = [rx, tx] (bits/s)
export type Dir = 'both' | 'rx' | 'tx';

export const PALETTE = ['#2f81f7', '#3fb950', '#f0883e', '#bc8cff', '#f778ba', '#39c5cf', '#d29922', '#ff7b72', '#7ee787', '#a5d6ff', '#e3b341', '#8b949e'];

const niceMax = (v: number) => {
  if (v <= 0) return 1000;
  const p = 10 ** Math.floor(Math.log10(v));
  const f = v / p;
  return (f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10) * p;
};
const clock = (t: number) => new Date(t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });

export function TrafficChart({ points, series, colors, labels = {}, dir, windowSec, height = 340 }: {
  points: Point[]; series: string[]; colors: Record<string, string>; labels?: Record<string, string>; dir: Dir; windowSec: number; height?: number;
}) {
  const wrap = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(800);
  const [hover, setHover] = useState<number | null>(null);

  useEffect(() => {
    const el = wrap.current!;
    const ro = new ResizeObserver(() => setWidth(Math.max(300, el.clientWidth)));
    ro.observe(el); setWidth(Math.max(300, el.clientWidth));
    return () => ro.disconnect();
  }, []);

  const L = 70, R = 12, T = 10, B = 24;
  const w = width - L - R, h = height - T - B;
  const now = points.length ? points[points.length - 1].t : Date.now();
  const t0 = now - windowSec * 1000;
  const vis = useMemo(() => points.filter((p) => p.t >= t0), [points, t0]);

  const lines = useMemo(() => {
    const out: { name: string; kind: 'rx' | 'tx'; get: (p: Point) => number | undefined }[] = [];
    for (const s of series) {
      if (dir !== 'tx') out.push({ name: s, kind: 'rx', get: (p) => p.v[s]?.[0] });
      if (dir !== 'rx') out.push({ name: s, kind: 'tx', get: (p) => p.v[s]?.[1] });
    }
    return out;
  }, [series, dir]);

  let max = 0;
  for (const l of lines) for (const p of vis) max = Math.max(max, l.get(p) ?? 0);
  const ymax = niceMax(max * 1.05);
  const x = (t: number) => L + ((t - t0) / (windowSec * 1000)) * w;
  const y = (v: number) => T + h - (v / ymax) * h;

  const paths = lines.map((l) => {
    let d = ''; let pen = false;
    for (const p of vis) {
      const v = l.get(p);
      if (v === undefined || Number.isNaN(v)) { pen = false; continue; }
      d += `${pen ? 'L' : 'M'}${x(p.t).toFixed(1)},${y(v).toFixed(1)}`; pen = true;
    }
    return d;
  });

  const yTicks = [0, 1, 2, 3, 4].map((i) => (ymax / 4) * i);
  const xTicks = [0, 1, 2, 3, 4].map((i) => t0 + ((windowSec * 1000) / 4) * i);

  const onMove = (e: React.MouseEvent<SVGSVGElement>) => {
    const r = e.currentTarget.getBoundingClientRect();
    const px = e.clientX - r.left;
    if (px < L || px > L + w || !vis.length) return setHover(null);
    const t = t0 + ((px - L) / w) * windowSec * 1000;
    let best = 0;
    for (let i = 1; i < vis.length; i++) if (Math.abs(vis[i].t - t) < Math.abs(vis[best].t - t)) best = i;
    setHover(best);
  };
  const hp = hover !== null ? vis[hover] : undefined;
  const tip = hp ? lines.map((l) => ({ l, v: l.get(hp) })).filter((a) => a.v !== undefined).sort((a, b) => b.v! - a.v!).slice(0, 12) : [];
  const tipLeft = hp && x(hp.t) > L + w / 2;

  return (
    <div ref={wrap} className="tchart" style={{ height }}>
      <svg width={width} height={height} onMouseMove={onMove} onMouseLeave={() => setHover(null)} role="img" aria-label="Tráfico por interfaz">
        {yTicks.map((v) => (
          <g key={v}>
            <line x1={L} x2={L + w} y1={y(v)} y2={y(v)} stroke="var(--line)" strokeDasharray={v === 0 ? undefined : '3 3'} />
            <text x={L - 8} y={y(v) + 4} textAnchor="end" fontSize="11" fill="var(--mut)">{fmtBits(v)}</text>
          </g>))}
        {xTicks.map((t, i) => <text key={t} x={x(t)} y={height - 6} textAnchor={i === 0 ? 'start' : i === 4 ? 'end' : 'middle'} fontSize="11" fill="var(--mut)">{clock(t)}</text>)}
        {lines.map((l, i) => (
          <path key={l.name + l.kind} d={paths[i]} fill="none" stroke={colors[l.name]} strokeWidth={1.8} strokeLinejoin="round"
            strokeDasharray={dir === 'both' && l.kind === 'tx' ? '5 3' : undefined} />))}
        {hp && <>
          <line x1={x(hp.t)} x2={x(hp.t)} y1={T} y2={T + h} stroke="var(--mut)" strokeDasharray="2 3" />
          {tip.map(({ l, v }) => <circle key={l.name + l.kind} cx={x(hp.t)} cy={y(v!)} r={3.5} fill={colors[l.name]} />)}
        </>}
      </svg>
      {hp && (
        <div className="ttip" style={{ [tipLeft ? 'right' : 'left']: tipLeft ? width - x(hp.t) + 12 : x(hp.t) + 12, top: 8 }}>
          <div className="muted small">{clock(hp.t)}</div>
          {tip.map(({ l, v }) => (
            <div key={l.name + l.kind}><span className="sw" style={{ background: colors[l.name] }} />{labels[l.name] ?? l.name}{dir === 'both' ? (l.kind === 'rx' ? ' ▼' : ' ▲') : ''} <b>{fmtBits(v!)}</b></div>))}
        </div>)}
      {series.length === 0 && <div className="empty-chart muted">Selecciona al menos una interfaz</div>}
    </div>
  );
}
