const bool = (v: string | undefined, d: boolean) => (v === undefined ? d : v === 'true' || v === '1');

export const config = {
  port: Number(process.env.PORT ?? 3000),
  router: {
    host: process.env.ROUTER_HOST ?? '192.168.0.1',
    port: Number(process.env.ROUTER_PORT ?? 8729),
    user: process.env.ROUTER_USER ?? '',
    password: process.env.ROUTER_PASS ?? '',
    tls: bool(process.env.ROUTER_TLS, true),
    // false = acepta certificado autofirmado del router (típico en MikroTik)
    verifyCert: bool(process.env.ROUTER_TLS_VERIFY, false),
  },
  app: {
    user: process.env.APP_USER ?? 'admin',
    pass: process.env.APP_PASS ?? '',
    readOnly: bool(process.env.APP_READONLY, false),
    cookieSecure: bool(process.env.COOKIE_SECURE, false),
    sessionHours: Number(process.env.SESSION_HOURS ?? 12),
  },
  dataDir: process.env.DATA_DIR ?? './data',
};

export function assertConfig() {
  const missing: string[] = [];
  if (!config.router.user) missing.push('ROUTER_USER');
  if (!config.router.password) missing.push('ROUTER_PASS');
  if (config.app.pass.length < 8) missing.push('APP_PASS (mínimo 8 caracteres)');
  if (missing.length) {
    console.error('Faltan variables de entorno: ' + missing.join(', '));
    process.exit(1);
  }
}
