import { useEffect, useReducer, useState } from 'react';
import { api } from './api';

/** IPs en la address-list "Banned" del router (bloqueo total en ambos sentidos vía firewall raw). */
interface Banned { id: string; ip: string; comment: string; created: string; disabled: boolean }

let banned = new Set<string>();
let loaded = false;
const subs = new Set<() => void>();
const reload = () => api<Banned[]>('/api/banned').then((r) => {
  banned = new Set(r.filter((b) => !b.disabled).map((b) => b.ip));
  subs.forEach((f) => f());
});

export function useBanned(): Set<string> {
  const [, bump] = useReducer((x: number) => x + 1, 0);
  useEffect(() => {
    subs.add(bump);
    if (!loaded) { loaded = true; reload().catch(() => { loaded = false; }); }
    return () => { subs.delete(bump); };
  }, []);
  return banned;
}

const isIPv4 = (ip: string) => /^\d{1,3}(\.\d{1,3}){3}$/.test(ip);

export function BanButton({ ip, banned, local, icon }: { ip: string; banned: Set<string>; local: boolean; icon?: boolean }) {
  const [busy, setBusy] = useState(false);
  if (!isIPv4(ip)) return null;
  const on = banned.has(ip);
  const click = async () => {
    const msg = on
      ? `¿Desbloquear ${ip}? Se quitará de la lista «Banned» del router.`
      : `¿Bloquear ${ip}? Se añadirá a la lista «Banned» del router y se cortará TODO el tráfico con esa IP (entrante y saliente), incluidas las conexiones abiertas.`
        + (local ? '\n\n⚠ Es una IP de la red local: el equipo se quedará sin conexión por completo.' : '');
    if (!confirm(msg)) return;
    setBusy(true);
    try {
      await api(on ? `/api/banned/${encodeURIComponent(ip)}` : '/api/banned', on ? { method: 'DELETE' } : { method: 'POST', body: { ip } });
      await reload();
    } catch (e: any) { alert(e.message); } finally { setBusy(false); }
  };
  return (
    icon ? <button className={'icon' + (on ? ' on-bad' : '')} onClick={click} disabled={busy}
      title={on ? 'Bloqueada en el router: pulsa para desbloquear' : 'Bloquear todo el tráfico con esta IP en el router (lista Banned)'}>{busy ? '…' : '🚫'}</button> :
    <button className={'ban-btn' + (on ? ' on' : '')} onClick={click} disabled={busy}
      title={on ? 'Quitar de la lista Banned del router' : 'Bloquear todo el tráfico con esta IP en el router'}>
      {on ? 'Desbloquear' : '🚫 Bloquear'}
    </button>
  );
}
