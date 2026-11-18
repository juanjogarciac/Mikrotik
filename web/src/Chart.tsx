import { useEffect, useRef } from 'react';
import uPlot from 'uplot';
import 'uplot/dist/uPlot.min.css';
import { fmtBits } from './api';

/** data = [tiempos(s), serie1, serie2...] */
export function Chart({ data, labels, height = 260, fmt = fmtBits }: { data: number[][]; labels: string[]; height?: number; fmt?: (n: number) => string }) {
  const el = useRef<HTMLDivElement>(null);
  const plot = useRef<uPlot | undefined>(undefined);

  useEffect(() => {
    const colors = ['#3fb950', '#58a6ff', '#d29922', '#f85149'];
    const p = new uPlot({
      width: el.current!.clientWidth, height,
      scales: { x: { time: true } },
      axes: [{ stroke: '#8b949e', grid: { stroke: '#21262d' } },
             { stroke: '#8b949e', grid: { stroke: '#21262d' }, size: 80, values: (_u, v) => v.map(fmt) }],
      series: [{}, ...labels.map((label, i) => ({ label, stroke: colors[i % 4], width: 2, fill: colors[i % 4] + '22', value: (_u: uPlot, v: number | null) => (v == null ? '-' : fmt(v)) }))],
      legend: { live: true },
    }, data as any, el.current!);
    plot.current = p;
    const ro = new ResizeObserver(() => p.setSize({ width: el.current!.clientWidth, height }));
    ro.observe(el.current!);
    return () => { ro.disconnect(); p.destroy(); };
  }, [labels.join('|')]);

  useEffect(() => { plot.current?.setData(data as any); }, [data]);
  return <div ref={el} className="chart" />;
}
