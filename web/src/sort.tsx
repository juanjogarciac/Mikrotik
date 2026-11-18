import { useCallback, useState, type ReactNode } from 'react';

export type SortState = { key: string; dir: 1 | -1 } | null;

const DUR = /^(?:(\d+)w)?(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?(?:(\d+)ms)?$/;
const IP = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:[/:-].*)?$/;

/** Valor numérico ordenable de un campo de RouterOS (número, IPv4, duración) o null si es texto. */
function num(v: unknown): number | null {
  if (typeof v === 'number') return v;
  if (typeof v === 'boolean') return v ? 1 : 0;
  const s = String(v).trim();
  if (/^-?\d+(\.\d+)?$/.test(s)) return Number(s);
  const ip = IP.exec(s);
  if (ip) return ((+ip[1] * 256 + +ip[2]) * 256 + +ip[3]) * 256 + +ip[4];
  const hms = /^(?:(\d+)d)?(\d{1,2}):(\d{2}):(\d{2})$/.exec(s);
  if (hms) return +(hms[1] ?? 0) * 86400 + +hms[2] * 3600 + +hms[3] * 60 + +hms[4];
  const d = s && DUR.exec(s);
  if (d) return +(d[1] ?? 0) * 604800 + +(d[2] ?? 0) * 86400 + +(d[3] ?? 0) * 3600 + +(d[4] ?? 0) * 60 + +(d[5] ?? 0) + +(d[6] ?? 0) / 1000;
  return null;
}

const empty = (v: unknown) => v === undefined || v === null || v === '';

export function compare(a: unknown, b: unknown): number {
  const na = num(a), nb = num(b);
  if (na !== null && nb !== null && na !== nb) return na - nb;
  if (na !== null && nb !== null) return String(a).localeCompare(String(b), undefined, { numeric: true });
  return String(a).localeCompare(String(b), undefined, { numeric: true, sensitivity: 'base' });
}

export function sortRows<T>(rows: T[], sort: SortState, get: (r: T, k: string) => unknown): T[] {
  if (!sort) return rows;
  const { key, dir } = sort;
  return [...rows].sort((x, y) => {
    const a = get(x, key), b = get(y, key);
    if (empty(a) || empty(b)) return empty(a) && empty(b) ? 0 : empty(a) ? 1 : -1; // vacíos siempre al final
    return compare(a, b) * dir;
  });
}

/** Estado de orden: clic = ascendente → descendente → sin orden. */
export function useSort(initial: SortState = null) {
  const [sort, setSort] = useState<SortState>(initial);
  const toggle = useCallback((key: string) => setSort((s) => (!s || s.key !== key ? { key, dir: 1 } : s.dir === 1 ? { key, dir: -1 } : null)), []);
  return { sort, toggle };
}

export function Th({ k, sort, onSort, children, className }: { k: string; sort: SortState; onSort: (k: string) => void; children?: ReactNode; className?: string }) {
  const on = sort?.key === k;
  return (
    <th className={`sortable ${on ? 'sorted' : ''} ${className ?? ''}`} onClick={() => onSort(k)} aria-sort={on ? (sort!.dir === 1 ? 'ascending' : 'descending') : 'none'}>
      {children}<span className="arrow">{on ? (sort!.dir === 1 ? ' ▲' : ' ▼') : ' ↕'}</span>
    </th>
  );
}

export interface Col<T> { key: string; label: ReactNode; get?: (r: T) => unknown; render?: (r: T) => ReactNode; sortable?: boolean; className?: string }

/** Tabla simple con cabeceras ordenables. */
export function DataTable<T>({ columns, rows, rowKey, empty: emptyMsg = 'Sin datos', initial = null, rowClass, onRow, limit }: {
  columns: Col<T>[]; rows: T[]; rowKey?: (r: T, i: number) => string | number; empty?: ReactNode; initial?: SortState;
  rowClass?: (r: T) => string; onRow?: (r: T) => void; limit?: number;
}) {
  const { sort, toggle } = useSort(initial);
  const getter = (r: T, k: string) => { const c = columns.find((x) => x.key === k); return c?.get ? c.get(r) : (r as any)[k]; };
  const sorted = sortRows(rows, sort, getter);
  const shown = limit ? sorted.slice(0, limit) : sorted;
  return (
    <div className="tablewrap"><table>
      <thead><tr>{columns.map((c) => c.sortable === false
        ? <th key={c.key}>{c.label}</th>
        : <Th key={c.key} k={c.key} sort={sort} onSort={toggle} className={c.className}>{c.label}</Th>)}</tr></thead>
      <tbody>
        {shown.map((r, i) => (
          <tr key={rowKey ? rowKey(r, i) : i} className={rowClass?.(r)} onClick={onRow ? () => onRow(r) : undefined} style={onRow ? { cursor: 'pointer' } : undefined}>
            {columns.map((c) => <td key={c.key} className={c.className}>{c.render ? c.render(r) : String(getter(r, c.key) ?? '')}</td>)}
          </tr>))}
        {shown.length === 0 && <tr><td colSpan={columns.length} className="muted">{emptyMsg}</td></tr>}
        {limit !== undefined && sorted.length > limit && <tr><td colSpan={columns.length} className="muted">Mostrando {limit} de {sorted.length}</td></tr>}
      </tbody>
    </table></div>
  );
}
