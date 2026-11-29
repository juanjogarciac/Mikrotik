import { useCallback, useEffect, useMemo, useState } from 'react';
import { api, list } from './api';
import { isPrivateIp, normMac, stripPort, useHosts, useIpInfo, useMacInfo } from './lookup';
import { IfName, IpName, ipAlias, ifText, useIfAliases } from './aliases';
import { PortScanBar, portsText, usePortScan } from './portscan';
import type { ResourceDef } from './resources';
import { Th, compare, sortRows, useSort } from './sort';

const GROUP_PAGE = 200;
const IF_COLS = new Set(['interface', 'in-interface', 'out-interface']);
const IP_COLS = new Set(['src-address', 'dst-address', 'reply-src-address', 'reply-dst-address', 'address']);

export function ResourcePage({ def, readOnlyApp }: { def: ResourceDef; readOnlyApp: boolean }) {
  const [rows, setRows] = useState<any[]>([]);
  const [filter, setFilter] = useState('');
  const [err, setErr] = useState('');
  const [form, setForm] = useState<{ id?: string; values: Record<string, string> } | null>(null);
  const [loading, setLoading] = useState(true);
  const [open, setOpen] = useState<Record<string, boolean>>({});
  const [more, setMore] = useState<Record<string, number>>({});
  const { sort, toggle } = useSort();

  const load = useCallback(async () => {
    try {
      let r = await list(def.key);
      if (def.key === 'log') r = r.slice(-300).reverse();
      setRows(r); setErr('');
    } catch (e: any) { setErr(e.message); } finally { setLoading(false); }
  }, [def.key]);

  useEffect(() => { setLoading(true); setForm(null); setFilter(''); setOpen({}); setMore({}); load(); }, [load]);
  useEffect(() => {
    if (!def.refresh) return;
    const t = setInterval(load, def.refresh);
    return () => clearInterval(t);
  }, [def.refresh, load]);

  // ---- enriquecimiento: equipo local, geolocalización de IP y fabricante de MAC ----
  const ipField = def.enrich?.ip, macField = def.enrich?.mac;
  const useIps = def.columns.some((c) => IP_COLS.has(c)) && def.key !== 'dhcp-lease';
  const hosts = useHosts(!!def.enrich || useIps);
  const ifAliases = useIfAliases();
  const isLeases = def.key === 'dhcp-lease';
  const scan = usePortScan(isLeases);
  const unique = (xs: string[], n: number) => [...new Set(xs.filter(Boolean))].slice(0, n);
  const publicCandidates = useMemo(
    () => (ipField ? unique(rows.map((r) => stripPort(String(r[ipField] ?? ''))).filter((ip) => !hosts.byIp.has(ip)), 150) : []),
    [rows, ipField, hosts]);
  const macCandidates = useMemo(() => {
    const m: string[] = [];
    if (macField) for (const r of rows) if (r[macField]) m.push(normMac(r[macField]));
    if (ipField) for (const r of rows) { const h = hosts.byIp.get(stripPort(String(r[ipField] ?? ''))); if (h?.mac) m.push(h.mac); }
    return unique(m, 150);
  }, [rows, macField, ipField, hosts]);
  const ipInfo = useIpInfo(publicCandidates);
  const macInfo = useMacInfo(macCandidates);

  const data = useMemo(() => {
    return rows.map((r) => {
      const o = { ...r };
      // alias (interfaces y equipos del lease) también buscables con el filtro
      if (r.interface) o._iface = ifText(ifAliases, r.interface);
      if (isLeases && r.address) o._ports = portsText(scan.results[r.address]);
      if (useIps) o._aliases = def.columns.filter((c) => IP_COLS.has(c)).map((c) => ipAlias(hosts.byIp, r[c])).filter(Boolean).join(' ');
      if (def.key === 'connections' && r['src-address']) {
        const src = stripPort(String(r['src-address']));
        const local = isPrivateIp(src) || hosts.byIp.has(src) || hosts.own.has(src);
        o._dir = local ? 'saliente' : 'entrante';
      }
      if (!def.enrich) return o;
      if (macField && r[macField]) {
        const mac = normMac(r[macField]);
        o._host = hosts.byMac.get(mac)?.host ?? '';
        o._vendor = macInfo.get(mac)?.vendor ?? '';
      }
      if (ipField && r[ipField]) {
        const ip = stripPort(String(r[ipField]));
        const h = hosts.byIp.get(ip);
        // la MAC solo se muestra traducida (fabricante); sin traducir no se enseña
        if (h) o._srcinfo = [h.host, h.mac ? macInfo.get(h.mac)?.vendor : ''].filter(Boolean).join(' · ') || 'equipo local';
        else {
          const g = ipInfo.get(ip);
          if (g?.private) o._srcinfo = 'red privada';
          else if (g?.country) {
            o._srcinfo = `${g.flag ?? ''} ${[g.city, g.region, g.cc].filter(Boolean).join(', ')} · ${g.isp || g.org || ''}${g.asn ? ` (AS${g.asn})` : ''}`.trim();
            if (g.lat !== undefined && g.lon !== undefined) o._map = `https://www.openstreetmap.org/?mlat=${g.lat}&mlon=${g.lon}#map=9/${g.lat}/${g.lon}`;
          } else if (g?.unknown) o._srcinfo = 'sin datos';
        }
      }
      return o;
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [rows, hosts, ipInfo.size, macInfo.size, def.enrich, ifAliases, useIps, scan.results]);

  const filtered = useMemo(() => {
    const f = filter.trim().toLowerCase();
    const r = !f ? data : data.filter((x) => Object.values(x).some((v) => String(v).toLowerCase().includes(f)));
    return sortRows(r, sort, (x, k) => x[k]);
  }, [data, filter, sort]);

  // ---- agrupación ----
  const grouped = useMemo(() => {
    const g = def.grouping;
    if (!g) return null;
    const secs = new Map<string, Map<string, any[]>>();
    for (const r of filtered) {
      const s = g.section?.(r) ?? '';
      if (!secs.has(s)) secs.set(s, new Map());
      const m = secs.get(s)!;
      const k = g.group(r);
      if (!m.has(k)) m.set(k, []);
      m.get(k)!.push(r);
    }
    const order = (names: string[], pref?: string[]) =>
      [...names].sort((a, b) => {
        const ia = pref?.indexOf(a) ?? -1, ib = pref?.indexOf(b) ?? -1;
        if (ia >= 0 || ib >= 0) return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib);
        return compare(a, b);
      });
    return order([...secs.keys()], g.sectionOrder).map((s) => ({
      name: s,
      groups: order([...secs.get(s)!.keys()], g.groupOrder).map((k) => ({ name: k, key: `${s}|${k}`, rows: secs.get(s)!.get(k)! })),
    }));
  }, [filtered, def.grouping]);

  const isOpen = (key: string) => (filter.trim() ? true : open[key] ?? !def.grouping?.collapsed);
  const setAll = (v: boolean) => setOpen(Object.fromEntries((grouped ?? []).flatMap((s) => s.groups.map((g) => [g.key, v]))));

  const run = async (fn: () => Promise<unknown>, confirmMsg?: string) => {
    if (confirmMsg && !confirm(confirmMsg)) return;
    try { await fn(); await load(); } catch (e: any) { setErr(e.message); }
  };

  const canEdit = !readOnlyApp && !def.readOnly && def.fields;
  const base = `/api/r/${def.key}`;

  const save = async () => {
    if (!form) return;
    const body = Object.fromEntries(Object.entries(form.values).filter(([, v]) => v !== ''));
    await run(() => api(form.id ? `${base}/${form.id}` : base, { method: form.id ? 'PATCH' : 'POST', body }));
    setForm(null);
  };

  const cell = (r: any, c: string) => {
    const v = r[c];
    const t = v === undefined || v === '' ? '' : String(v);
    if (c === '_srcinfo' && r._map && t) return <a href={r._map} target="_blank" rel="noreferrer" title="Ver en el mapa">{t} ↗</a>;
    if (c === '_ports') {
      const sr = scan.results[r.address];
      if (!sr) return scan.job?.running && scan.job.hosts.includes(r.address) ? <span className="muted">escaneando…</span> : '';
      if (!sr.ports.length) return <span className="muted">ninguno{sr.partial ? ' (parcial)' : ''}</span>;
      return <span className="ports" title={`${t}\nEscaneado ${new Date(sr.scannedAt).toLocaleString()}${sr.partial ? ' (parcial)' : ''}`}>
        {sr.ports.map((p) => <span key={p.port} className="port">{p.port}{p.service && <span className="muted">({p.service})</span>}</span>)}
        {sr.partial && <span className="muted small"> parcial</span>}</span>;
    }
    if (t && IF_COLS.has(c)) return <IfName name={t} aliases={ifAliases} />;
    if (t && useIps && IP_COLS.has(c)) return <IpName value={t} byIp={hosts.byIp} />;
    return t;
  };

  const renderRow = (r: any, i: number) => (
    <tr key={r['.id'] ?? i} className={[r.disabled === 'true' ? 'off' : '', r._dir === 'entrante' ? 'dir-in' : r._dir === 'saliente' ? 'dir-out' : ''].join(' ')}>
      {def.columns.map((c) => <td key={c} title={String(r[c] ?? '')}>{cell(r, c)}</td>)}
      <td className="nowrap">
        {!readOnlyApp && def.toggle && r['.id'] && r.dynamic !== 'true' && (
          <button onClick={() => run(() => api(`${base}/${r['.id']}/${r.disabled === 'true' ? 'enable' : 'disable'}`, { method: 'POST' }))}>
            {r.disabled === 'true' ? 'Activar' : 'Desactivar'}
          </button>)}
        {canEdit && r['.id'] && r.dynamic !== 'true' && (
          <button onClick={() => setForm({ id: r['.id'], values: Object.fromEntries(def.fields!.map((f) => [f.name, r[f.name] ? String(r[f.name]) : ''])) })}>Editar</button>)}
        {!readOnlyApp && (def.canRemove || canEdit) && r['.id'] && r.dynamic !== 'true' && (
          <button className="danger" onClick={() => run(() => api(`${base}/${r['.id']}`, { method: 'DELETE' }), '¿Eliminar esta entrada?')}>✕</button>)}
      </td>
    </tr>
  );

  const groupRows = (key: string, rs: any[]) => {
    const n = more[key] ?? GROUP_PAGE;
    return <>
      {rs.slice(0, n).map(renderRow)}
      {rs.length > n && <tr><td colSpan={99}><button onClick={() => setMore({ ...more, [key]: n + 500 })}>Mostrar {Math.min(500, rs.length - n)} más ({rs.length - n} restantes)</button></td></tr>}
    </>;
  };

  return (
    <div>
      <div className="toolbar">
        <h2>{def.title}</h2>
        {def.key === 'connections' && <span className="legend-dir"><span className="in">entrante</span><span className="out">saliente</span></span>}
        <input placeholder="Filtrar…" value={filter} onChange={(e) => setFilter(e.target.value)} />
        <span className="muted">{filtered.length}/{rows.length}</span>
        {grouped && <><button onClick={() => setAll(true)}>Expandir todo</button><button onClick={() => setAll(false)}>Contraer todo</button></>}
        <button onClick={load} title="Actualizar">↻</button>
        {canEdit && <button className="primary" onClick={() => setForm({ values: {} })}>+ Añadir</button>}
      </div>
      {err && <div className="error">{err}</div>}
      {isLeases && <PortScanBar scan={scan} />}

      {form && def.fields && (
        <div className="card form">
          <h3>{form.id ? 'Editar' : 'Nueva entrada'}</h3>
          <div className="grid">
            {def.fields.map((f) => (
              <label key={f.name}>{f.label}
                {f.type === 'select' ? (
                  <select value={form.values[f.name] ?? ''} onChange={(e) => setForm({ ...form, values: { ...form.values, [f.name]: e.target.value } })}>
                    <option value="" />{f.options!.map((o) => <option key={o}>{o}</option>)}
                  </select>
                ) : f.type === 'bool' ? (
                  <select value={form.values[f.name] ?? ''} onChange={(e) => setForm({ ...form, values: { ...form.values, [f.name]: e.target.value } })}>
                    <option value="" /><option value="yes">sí</option><option value="no">no</option>
                  </select>
                ) : (
                  <input value={form.values[f.name] ?? ''} placeholder={f.placeholder} onChange={(e) => setForm({ ...form, values: { ...form.values, [f.name]: e.target.value } })} />
                )}
              </label>
            ))}
          </div>
          <div className="actions"><button className="primary" onClick={save}>Guardar</button><button onClick={() => setForm(null)}>Cancelar</button></div>
        </div>
      )}

      <div className="tablewrap">
        <table>
          <thead><tr>
            {def.columns.map((c) => <Th key={c} k={c} sort={sort} onSort={toggle}>{def.labels?.[c] ?? c}</Th>)}
            <th />
          </tr></thead>
          <tbody>
            {loading && <tr><td colSpan={99} className="muted">Cargando…</td></tr>}
            {grouped
              ? grouped.map((s) => (
                <SectionRows key={s.name} name={s.name} count={s.groups.reduce((a, g) => a + g.rows.length, 0)}>
                  {s.groups.map((g) => (
                    <GroupRows key={g.key} name={g.name} count={g.rows.length} open={isOpen(g.key)} onToggle={() => setOpen({ ...open, [g.key]: !isOpen(g.key) })}>
                      {isOpen(g.key) && groupRows(g.key, g.rows)}
                    </GroupRows>))}
                </SectionRows>))
              : filtered.slice(0, more._all ?? 500).map(renderRow)}
            {!grouped && filtered.length > (more._all ?? 500) && (
              <tr><td colSpan={99}><button onClick={() => setMore({ ...more, _all: (more._all ?? 500) + 500 })}>Mostrar más ({filtered.length - (more._all ?? 500)} restantes)</button></td></tr>)}
            {!loading && filtered.length === 0 && <tr><td colSpan={99} className="muted">Sin resultados</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function SectionRows({ name, count, children }: { name: string; count: number; children: React.ReactNode }) {
  return <>
    {name && <tr className="section"><td colSpan={99}>{name} <span className="muted">· {count}</span></td></tr>}
    {children}
  </>;
}

function GroupRows({ name, count, open, onToggle, children }: { name: string; count: number; open: boolean; onToggle: () => void; children: React.ReactNode }) {
  return <>
    <tr className="grp" onClick={onToggle}><td colSpan={99}><span className="caret">{open ? '▾' : '▸'}</span> {name} <span className="muted">· {count}</span></td></tr>
    {children}
  </>;
}
