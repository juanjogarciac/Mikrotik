import { createRequire } from 'node:module';
import { RouterOSAPI, RStream } from 'node-routeros';
import { config } from '../config.js';

// RouterOS >= 7.18 responde "!empty" (y luego "!done") cuando una tabla no tiene filas.
// node-routeros 1.6.x no lo conoce y lanza una excepción que tumba el proceso: se ignora aquí.
const require = createRequire(import.meta.url);
const { Channel } = require('node-routeros/dist/Channel.js');
const origProcess = Channel.prototype.processPacket;
Channel.prototype.processPacket = function (this: unknown, packet: string[]) {
  if (packet[0] === '!empty') return;
  return origProcess.call(this, packet);
};

type Params = string[];

class Router {
  private api?: RouterOSAPI;
  private connecting?: Promise<RouterOSAPI>;
  status: 'connecting' | 'online' | 'offline' = 'offline';
  lastError = '';

  private async connect(): Promise<RouterOSAPI> {
    const r = config.router;
    const api = new RouterOSAPI({
      host: r.host,
      port: r.port,
      user: r.user,
      password: r.password,
      timeout: 15,
      keepalive: true,
      tls: r.tls ? { rejectUnauthorized: r.verifyCert } : undefined,
    });
    // evita que un 'error' sin listener tire el proceso
    api.on('error', (e: unknown) => this.drop(api, e));
    api.on('close', () => this.drop(api, new Error('conexión cerrada')));
    this.status = 'connecting';
    await api.connect();
    this.status = 'online';
    this.lastError = '';
    return api;
  }

  private drop(api: RouterOSAPI, e: unknown) {
    if (this.api === api) {
      this.api = undefined;
      this.status = 'offline';
      this.lastError = e instanceof Error ? e.message : String(e);
    }
  }

  async get(): Promise<RouterOSAPI> {
    if (this.api) return this.api;
    if (!this.connecting) {
      this.connecting = this.connect()
        .then((a) => (this.api = a))
        .catch((e) => {
          this.status = 'offline';
          this.lastError = e instanceof Error ? e.message : String(e);
          throw e;
        })
        .finally(() => (this.connecting = undefined));
    }
    return this.connecting;
  }

  async run(params: Params): Promise<any[]> {
    const api = await this.get();
    try {
      return await api.write(params);
    } catch (e: any) {
      // errores de red => forzar reconexión; errores del router (trap) se propagan tal cual
      if (/ECONN|EPIPE|ETIMEDOUT|timed? ?out|closed|socket/i.test(String(e?.message ?? e))) {
        this.drop(api, e);
      }
      throw e;
    }
  }

  async stream(params: Params, cb: (err: Error | null, data?: any) => void): Promise<RStream> {
    const api = await this.get();
    return api.stream(params, (err: Error, data?: any) => cb(err ?? null, data));
  }
}

export const router = new Router();

const KEY = /^[a-zA-Z0-9][a-zA-Z0-9.\-_]*$/;

/** {a:'1', 'b-c':'x'} -> ['=a=1','=b-c=x'] ; ignora undefined/null */
export function attrs(obj: Record<string, unknown>, prefix = '='): string[] {
  const out: string[] = [];
  for (const [k, v] of Object.entries(obj)) {
    if (v === undefined || v === null) continue;
    if (!KEY.test(k) && k !== '.id') throw new Error(`Atributo inválido: ${k}`);
    out.push(`${prefix}${k}=${typeof v === 'boolean' ? (v ? 'yes' : 'no') : String(v)}`);
  }
  return out;
}
