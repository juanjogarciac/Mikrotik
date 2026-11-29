import { useEffect, useState } from 'react';
import { NavLink, Navigate, Route, Routes, useNavigate } from 'react-router-dom';
import { api } from './api';
import { Dashboard, Interfaces, Torch, Traffic } from './pages';
import { FirewallPage } from './FirewallPage';
import { CaptureView, CapturesPage } from './captures';
import { ResourcePage } from './ResourcePage';
import { DroppedPage } from './drops';
import { RESOURCES } from './resources';

function Login({ onOk }: { onOk: (me: any) => void }) {
  const [user, setUser] = useState('admin'); const [password, setPassword] = useState(''); const [err, setErr] = useState('');
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    try { onOk(await api('/api/login', { method: 'POST', body: { user, password } })); } catch (x: any) { setErr(x.message); }
  };
  return (
    <form className="login card" onSubmit={submit}>
      <h2>MikroTik Manager</h2>
      <input value={user} onChange={(e) => setUser(e.target.value)} placeholder="Usuario" autoComplete="username" />
      <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} placeholder="Contraseña" autoComplete="current-password" autoFocus />
      {err && <div className="error">{err}</div>}
      <button className="primary">Entrar</button>
    </form>
  );
}

export default function App() {
  const [me, setMe] = useState<any>(null);
  const [ready, setReady] = useState(false);
  const [status, setStatus] = useState<any>();
  const nav = useNavigate();

  useEffect(() => { api('/api/me').then(setMe).catch(() => {}).finally(() => setReady(true)); }, []);
  useEffect(() => {
    if (!me) return;
    const t = () => api('/api/status').then(setStatus).catch(() => setStatus({ status: 'offline' }));
    t(); const i = setInterval(t, 5000); return () => clearInterval(i);
  }, [me]);

  if (!ready) return null;
  if (!me) return <Login onOk={setMe} />;

  const groups = [...new Set(RESOURCES.map((r) => r.group!))];
  return (
    <div className="layout">
      <nav>
        <div className="brand">MikroTik <small>Manager</small></div>
        <NavLink to="/" end>Dashboard</NavLink>
        <NavLink to="/interfaces">Interfaces</NavLink>
        <NavLink to="/traffic">Tráfico</NavLink>
        <NavLink to="/torch">Torch</NavLink>
        <NavLink to="/capturas">Capturas</NavLink>
        {groups.map((g) => (
          <div key={g}><div className="group">{g}</div>
            {RESOURCES.filter((r) => r.group === g).map((r) => <NavLink key={r.key} to={`/${g.toLowerCase()}/${r.key}`}>{r.title}</NavLink>)}
          </div>))}
        <div><div className="group">Listas</div><NavLink to="/dropped">Dropped</NavLink></div>
        <div className="spacer" />
        <div className="muted small"><span className={'dot ' + (status?.status === 'online' ? 'on' : 'down')} />Router: {status?.status ?? '…'}{me.readOnly && ' · solo lectura'}</div>
        <button onClick={async () => { await api('/api/logout', { method: 'POST' }); setMe(null); }}>Salir</button>
      </nav>
      <main>
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/interfaces" element={<Interfaces />} />
          <Route path="/traffic" element={<Traffic />} />
          <Route path="/torch" element={<Torch readOnlyApp={me.readOnly} onGoto={nav} />} />
          {RESOURCES.map((r) => <Route key={r.key} path={`/${r.group!.toLowerCase()}/${r.key}`} element={r.firewall ? <FirewallPage key={r.key} def={r} readOnlyApp={me.readOnly} /> : <ResourcePage key={r.key} def={r} readOnlyApp={me.readOnly} />} />)}
          <Route path="/dropped" element={<DroppedPage readOnly={me.readOnly} />} />
          <Route path="/capturas" element={<CapturesPage />} />
          <Route path="/capturas/:id" element={<CaptureView readOnly={me.readOnly} />} />
          <Route path="*" element={<Navigate to="/" />} />
        </Routes>
      </main>
    </div>
  );
}
