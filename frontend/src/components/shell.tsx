'use client';
import { useState } from 'react';
import { Activity, Boxes, FileClock, LayoutGrid, ListChecks, LogOut, ScanSearch } from 'lucide-react';
import { api, Tone } from '@/lib/api';
import { useApi } from '@/lib/use-api';

const NAV = [
  { href: '/', id: 'home', label: '扫描工作台', icon: ScanSearch },
  { href: '/dashboard/', id: 'dashboard', label: '态势总览', icon: LayoutGrid },
  { href: '/tasks/', id: 'tasks', label: '任务与历史', icon: ListChecks },
  { href: '/assets/', id: 'assets', label: '规则与模型', icon: Boxes },
  { href: '/behavior/', id: 'behavior', label: '行为证据', icon: FileClock },
  { href: '/statistics/', id: 'statistics', label: '运行统计', icon: Activity },
] as const;

export function Logo() {
  return <svg viewBox="0 0 32 32" aria-hidden="true"><path d="M16 2 29 9.5v13L16 30 3 22.5v-13Z" fill="#2c6b62"/><path d="M16 2 29 9.5 16 17 3 9.5Z" fill="#7fc3b6"/><path d="M16 17v13L3 22.5v-13Z" fill="#4c9488"/></svg>;
}

export function Shell({ view, title, subtitle, actions, children }: { view: (typeof NAV)[number]['id'] | 'report'; title: string; subtitle?: string; actions?: React.ReactNode; children: React.ReactNode }) {
  const probe = useApi<{ tasks: unknown[] }>('/v1/tasks?limit=1');
  const [notice, setNotice] = useState('');
  const state = probe.status === 'ready' ? 'online' : probe.status === 'unauthorized' ? 'locked' : probe.status === 'error' ? 'offline' : 'loading';
  const stateText = { online: '服务在线', locked: '需要连接', offline: '服务离线', loading: '正在连接' }[state];
  return <div className="shell">
    <a href="#main" className="skip-link">跳到主要内容</a>
    <header className="topbar">
      <a href="/" className="brand" translate="no"><Logo/>AEGISAV</a>
      <span className="scope-pill">本地静态分析 · 不执行文件</span>
      <nav className="nav" aria-label="主要导航">{NAV.map(item => <a key={item.id} href={item.href} aria-current={view === item.id ? 'page' : undefined} title={item.label}><item.icon aria-hidden="true"/><span className="label">{item.label}</span></a>)}</nav>
      <div className="top-actions">
        <span className="service-state" data-state={state} role="status"><i/>{stateText}</span>
        {state === 'online' && <button className="btn btn-ghost btn-icon" title="断开会话" aria-label="断开会话" onClick={async () => { try { await api('/v1/session', { method: 'DELETE' }); location.reload(); } catch { setNotice('断开失败'); } }}><LogOut/></button>}
      </div>
    </header>
    <div className="page-head"><div><h1>{title}</h1>{subtitle && <p>{subtitle}</p>}</div>{actions}</div>
    {notice && <p className="alert" role="alert">{notice}</p>}
    <main id="main" tabIndex={-1}>{children}</main>
    <footer className="footnote"><span>未命中、超时、错误与不可用都不代表文件安全。</span><span>五引擎静态检测 · evidence-or-v1 融合</span></footer>
  </div>;
}

export function Chip({ tone, children }: { tone: Tone; children: React.ReactNode }) {
  return <span className="chip" data-tone={tone}>{children}</span>;
}

export function AccessGate({ onConnected }: { onConnected: () => void }) {
  const [key, setKey] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  return <section className="card gate" data-tint="violet">
    <h2>连接本地检测服务</h2>
    <p className="card-sub">使用启动器生成的本地访问密钥。密钥只用于建立会话，不写入浏览器存储。</p>
    <form onSubmit={async event => {
      event.preventDefault(); setBusy(true); setError('');
      // Reload so every panel (including the header status) re-reads with the new session cookie.
      try { await api('/v1/session', { method: 'POST', headers: { Authorization: `Bearer ${key.trim()}` } }); setKey(''); onConnected(); location.reload(); }
      catch { setError('连接失败。请核对本地访问密钥与服务状态。'); }
      finally { setBusy(false); }
    }}>
      <label htmlFor="access-key">本地访问密钥</label>
      <input className="input" id="access-key" type="password" autoComplete="current-password" value={key} required onChange={event => setKey(event.target.value)}/>
      <button className="btn btn-primary" disabled={busy}>{busy ? '正在连接…' : '连接本地服务'}</button>
      <p className="notice" role="status" aria-live="polite">{error}</p>
    </form>
  </section>;
}

export function ErrorBar({ message, onRetry, label = '重试' }: { message: string; onRetry: () => void; label?: string }) {
  return <div className="alert" role="alert"><span>{message}</span><button className="btn" onClick={onRetry}>{label}</button></div>;
}
