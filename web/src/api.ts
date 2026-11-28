export class ApiError extends Error { constructor(public status: number, msg: string) { super(msg); } }

export async function api<T = any>(path: string, opts: { method?: string; body?: unknown } = {}): Promise<T> {
  const res = await fetch(path, {
    method: opts.method ?? 'GET',
    credentials: 'same-origin',
    // Content-Type solo si hay cuerpo: Fastify rechaza JSON vacío ("Body cannot be empty…")
    headers: opts.body === undefined ? { 'X-Requested-With': 'mikrotik-app' } : { 'Content-Type': 'application/json', 'X-Requested-With': 'mikrotik-app' },
    body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new ApiError(res.status, data.error ?? res.statusText);
  return data;
}

export const list = (key: string, q?: Record<string, string>) =>
  api<any[]>(`/api/r/${key}` + (q ? '?' + new URLSearchParams(q) : ''));

export function openWS(onMsg: (m: any) => void): { send: (o: unknown) => void; close: () => void } {
  let ws: WebSocket | undefined;
  let closed = false;
  const queue: string[] = [];
  const connect = () => {
    ws = new WebSocket(`${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/api/ws`);
    ws.onopen = () => { queue.splice(0).forEach((m) => ws!.send(m)); };
    ws.onmessage = (e) => onMsg(JSON.parse(e.data));
    ws.onclose = () => { if (!closed) setTimeout(connect, 2000); };
  };
  connect();
  return {
    send: (o) => { const s = JSON.stringify(o); ws?.readyState === 1 ? ws.send(s) : queue.push(s); },
    close: () => { closed = true; ws?.close(); },
  };
}

export const fmtBits = (b: number) => {
  if (typeof b !== 'number' || !Number.isFinite(b)) return '';
  const u = ['bps', 'kbps', 'Mbps', 'Gbps']; let i = 0;
  while (b >= 1000 && i < u.length - 1) { b /= 1000; i++; }
  return `${b.toFixed(b < 10 ? 2 : 1)} ${u[i]}`;
};
export const fmtBytes = (b: number) => {
  if (typeof b !== 'number' || !Number.isFinite(b)) return '';
  const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0;
  while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
  return `${b.toFixed(b < 10 && i ? 2 : 0)} ${u[i]}`;
};
