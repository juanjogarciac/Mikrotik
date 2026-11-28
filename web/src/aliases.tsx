import { useEffect, useReducer } from 'react';
import { api } from './api';
import { stripPort, type Host } from './lookup';

/** Alias de interfaces (guardados en la app). Caché global compartida por todas las páginas. */
let ifAliases: Record<string, string> = {};
let loaded = false;
const subs = new Set<() => void>();
const notify = () => subs.forEach((f) => f());

export async function setIfAlias(name: string, alias: string) {
  ifAliases = await api<Record<string, string>>('/api/aliases', { method: 'PUT', body: { name, alias } });
  notify();
}

export function useIfAliases(): Record<string, string> {
  const [, bump] = useReducer((x: number) => x + 1, 0);
  useEffect(() => {
    subs.add(bump);
    if (!loaded) { loaded = true; api<Record<string, string>>('/api/aliases').then((a) => { ifAliases = a; notify(); }).catch(() => { loaded = false; }); }
    return () => { subs.delete(bump); };
  }, []);
  return ifAliases;
}

/** Texto plano "alias (nombre)" para selects, leyendas y filtros. */
export const ifText = (a: Record<string, string>, name: string) => (name && a[name] ? `${a[name]} (${name})` : name);

/** Interfaz con alias: alias destacado y el nombre real en gris. */
export function IfName({ name, aliases }: { name?: string; aliases: Record<string, string> }) {
  if (!name) return null;
  const a = aliases[name];
  return a ? <span title={name}>{a} <span className="muted small">{name}</span></span> : <>{name}</>;
}

/** Alias de una IP interna (comentario del lease DHCP). Acepta "ip:puerto". */
export const ipAlias = (byIp: Map<string, Host>, v?: string) => (v ? byIp.get(stripPort(v))?.alias : undefined);

/** IP con alias del lease: alias destacado y la IP en gris. */
export function IpName({ value, byIp, children }: { value?: string; byIp: Map<string, Host>; children?: React.ReactNode }) {
  if (!value) return null;
  const a = ipAlias(byIp, value);
  const shown = children ?? value;
  return a ? <span title={value}>{a} <span className="muted small">{shown}</span></span> : <>{shown}</>;
}
