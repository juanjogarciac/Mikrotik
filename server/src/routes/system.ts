import type { FastifyInstance } from 'fastify';
import { router } from '../routeros/client.js';

export async function systemRoutes(app: FastifyInstance) {
  app.get('/api/status', async () => ({ status: router.status, error: router.lastError }));

  app.get('/api/system', async () => {
    const [res, ident, rb] = await Promise.all([
      router.run(['/system/resource/print']),
      router.run(['/system/identity/print']),
      router.run(['/system/routerboard/print']).catch(() => [{}]),
    ]);
    return { resource: res[0], identity: ident[0]?.name, routerboard: rb[0] };
  });

  // Tráfico instantáneo de todas las interfaces (para sparklines / polling ligero)
  app.get('/api/interfaces/stats', async () =>
    router.run(['/interface/print', '=stats=', '=.proplist=name,type,running,disabled,rx-byte,tx-byte,rx-packet,tx-packet,rx-error,tx-error']));
}
