import type { FastifyInstance } from 'fastify';
import type { RStream } from 'node-routeros';
import { router, attrs } from '../routeros/client.js';

const IFACE = /^[\w.\-@ ]{1,32}$/;
/** node-routeros entrega a veces un array de filas (!re agrupados) y a veces una sola fila. */
const rowsOf = (d: any): any[] => (Array.isArray(d) ? d : d ? [d] : []);
const ADDR = /^[0-9a-fA-F:.\/]{1,45}$/;

/**
 * WebSocket /api/ws. Cliente -> servidor:
 *   {type:'traffic', interface:'ether1'}                    (varias suscripciones permitidas)
 *   {type:'torch', interface:'ether1', src?:'', dst?:'', port?:'any', proto?:'any'}
 *   {type:'stop', id:'traffic:ether1' | 'torch'}
 * Servidor -> cliente: {id, data} | {id, error}
 */
export async function wsRoutes(app: FastifyInstance) {
  app.get('/api/ws', { websocket: true }, (socket) => {
    const streams = new Map<string, { stream?: RStream; timer?: NodeJS.Timeout }>();
    const send = (o: unknown) => { if (socket.readyState === 1) socket.send(JSON.stringify(o)); };

    const stop = async (id: string) => {
      const s = streams.get(id);
      if (!s) return;
      streams.delete(id);
      if (s.timer) clearInterval(s.timer);
      try { await s.stream?.stop(); } catch { /* ya cerrado */ }
    };

    socket.on('message', async (raw: Buffer) => {
      let m: any;
      try { m = JSON.parse(raw.toString()); } catch { return; }

      try {
        if (m.type === 'stop') { await stop(String(m.id)); return; }

        if (!IFACE.test(m.interface ?? '')) return send({ error: 'Interfaz inválida' });

        if (m.type === 'traffic') {
          const id = `traffic:${m.interface}`;
          if (streams.has(id)) return;
          streams.set(id, {});
          const stream = await router.stream(
            ['/interface/monitor-traffic', `=interface=${m.interface}`],
            (err, d) => {
              if (err) return send({ id, error: err.message });
              for (const r of rowsOf(d)) {
                const n = (k: string) => { const v = Number(r[k]); return Number.isFinite(v) ? v : 0; };
                send({ id, data: { t: Date.now(), rx: n('rx-bits-per-second'), tx: n('tx-bits-per-second'), rxp: n('rx-packets-per-second'), txp: n('tx-packets-per-second') } });
              }
            });
          streams.set(id, { stream });
        }

        if (m.type === 'torch') {
          const id = 'torch';
          await stop(id);
          for (const k of ['src', 'dst']) if (m[k] && !ADDR.test(m[k])) return send({ id, error: `${k} inválido` });
          const port = m.port && /^(any|\d{1,5}(-\d{1,5})?)$/.test(m.port) ? m.port : 'any';
          const proto = m.proto && /^(any|[a-z0-9\-]{1,12})$/.test(m.proto) ? m.proto : 'any';
          let buf: any[] = [];
          const timer = setInterval(() => { if (buf.length) { send({ id, data: buf }); buf = []; } }, 1000);
          streams.set(id, { timer });
          const stream = await router.stream(
            ['/tool/torch', ...attrs({
              interface: m.interface,
              'src-address': m.src || '0.0.0.0/0',
              'dst-address': m.dst || '0.0.0.0/0',
              port, 'ip-protocol': proto,
            })],
            (err, d) => {
              if (err) return send({ id, error: err.message });
              for (const r of rowsOf(d)) buf.push({
                src: r['src-address'], dst: r['dst-address'], proto: r['ip-protocol'], sport: r['src-port'], dport: r['dst-port'],
                tx: Number(r['tx'] ?? 0), rx: Number(r['rx'] ?? 0), txp: Number(r['tx-packets'] ?? 0), rxp: Number(r['rx-packets'] ?? 0),
              });
            });
          streams.set(id, { stream, timer });
        }
      } catch (e: any) {
        send({ error: e?.message ?? String(e) });
      }
    });

    socket.on('close', () => { for (const id of [...streams.keys()]) void stop(id); });
  });
}
