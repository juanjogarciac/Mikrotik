import { useCallback, useEffect, useMemo, useState } from 'react';
import { api, list } from './api';
import type { ResourceDef } from './resources';

export function ResourcePage({ def, readOnlyApp, initialFilter = '' }: { def: ResourceDef; readOnlyApp: boolean; initialFilter?: string }) {
  const [rows, setRows] = useState<any[]>([]);
  const [filter, setFilter] = useState(initialFilter);
  const [err, setErr] = useState('');
  const [form, setForm] = useState<{ id?: string; values: Record<string, string> } | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    try {
      let r = await list(def.key);
      if (def.key === 'log') r = r.slice(-300).reverse();
      setRows(r); setErr('');
    } catch (e: any) { setErr(e.message); } finally { setLoading(false); }
  }, [def.key]);

  useEffect(() => { setLoading(true); setForm(null); setFilter(initialFilter); load(); }, [load]);
  useEffect(() => {
    if (!def.refresh) return;
    const t = setInterval(load, def.refresh);
    return () => clearInterval(t);
  }, [def.refresh, load]);

  const shown = useMemo(() => {
    const f = filter.trim().toLowerCase();
    if (!f) return rows;
    return rows.filter((r) => Object.values(r).some((v) => String(v).toLowerCase().includes(f)));
  }, [rows, filter]);

  const run = async (fn: () => Promise<unknown>, confirmMsg?: string) => {
    if (confirmMsg && !confirm(confirmMsg)) return;
    try { await fn(); await load(); } catch (e: any) { setErr(e.message); }
  };

  const canEdit = !readOnlyApp && !def.readOnly && def.fields;
  const base = `/api/r/${def.key}`;

  const save = async () => {
    if (!form) return;
    // Solo se envían los campos con valor; en edición, los vacíos se omiten
    const body = Object.fromEntries(Object.entries(form.values).filter(([, v]) => v !== ''));
    await run(() => api(form.id ? `${base}/${form.id}` : base, { method: form.id ? 'PATCH' : 'POST', body }));
    setForm(null);
  };

  const move = (id: string, idx: number, dir: -1 | 1) => {
    const target = shown[idx + dir];
    if (!target) return;
    // move pone "id" delante de "destination"; al subir -> delante del anterior, al bajar -> delante del siguiente del siguiente
    const dest = dir === -1 ? target['.id'] : shown[idx + 2]?.['.id'];
    if (dest) run(() => api(`${base}/${id}/move`, { method: 'POST', body: { destination: dest } }));
  };

  const cell = (r: any, c: string) => {
    const v = r[c];
    return v === undefined || v === '' ? '' : String(v);
  };

  return (
    <div>
      <div className="toolbar">
        <h2>{def.title}</h2>
        <input placeholder="Filtrar…" value={filter} onChange={(e) => setFilter(e.target.value)} />
        <span className="muted">{shown.length}/{rows.length}</span>
        <button onClick={load}>↻</button>
        {canEdit && <button className="primary" onClick={() => setForm({ values: {} })}>+ Añadir</button>}
      </div>
      {err && <div className="error">{err}</div>}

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
          <thead><tr>{def.order && <th />}{def.columns.map((c) => <th key={c}>{c}</th>)}<th /></tr></thead>
          <tbody>
            {loading && <tr><td colSpan={99} className="muted">Cargando…</td></tr>}
            {shown.map((r, i) => (
              <tr key={r['.id'] ?? i} className={r.disabled === 'true' ? 'off' : ''}>
                {def.order && <td className="nowrap">
                  {canEdit && !filter && <><button title="Subir" onClick={() => move(r['.id'], i, -1)}>↑</button><button title="Bajar" onClick={() => move(r['.id'], i, 1)}>↓</button></>}
                </td>}
                {def.columns.map((c) => <td key={c}>{cell(r, c)}</td>)}
                <td className="nowrap">
                  {!readOnlyApp && def.toggle && r['.id'] && r.dynamic !== 'true' && (
                    <button onClick={() => run(() => api(`${base}/${r['.id']}/${r.disabled === 'true' ? 'enable' : 'disable'}`, { method: 'POST' }))}>
                      {r.disabled === 'true' ? 'Activar' : 'Desactivar'}
                    </button>)}
                  {canEdit && r['.id'] && r.dynamic !== 'true' && (
                    <button onClick={() => setForm({ id: r['.id'], values: Object.fromEntries(def.fields!.map((f) => [f.name, r[f.name] && f.name !== 'password' ? String(r[f.name]) : ''])) })}>Editar</button>)}
                  {!readOnlyApp && (def.canRemove || canEdit) && r['.id'] && r.dynamic !== 'true' && (
                    <button className="danger" onClick={() => run(() => api(`${base}/${r['.id']}`, { method: 'DELETE' }), '¿Eliminar esta entrada?')}>✕</button>)}
                </td>
              </tr>
            ))}
            {!loading && shown.length === 0 && <tr><td colSpan={99} className="muted">Sin resultados</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  );
}
