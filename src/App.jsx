import { useEffect, useRef, useState } from 'react';
import { Activity, Building2, Check, Globe, Info, LayoutDashboard, Gauge, LayoutGrid, LogOut, Menu, Monitor, Plus, RefreshCw, Router as RouterIcon, ShieldBan, UsersRound, X } from 'lucide-react';
import { api, dateTime, queryString, roleLabel, setSession } from './api';
import { useResource } from './hooks';
import Auth from './Auth';
import ThemeToggle from './ThemeToggle';
import { BlockDialog, ErrorBox, Loading, Logo, Modal } from './components';
import Dashboard from './pages/Dashboard';
import Overview from './pages/Overview';
import Clients from './pages/Clients';
import Performance from './pages/Performance';
import Sites from './pages/Sites';
import Blocks from './pages/Blocks';
import Companies from './pages/Companies';
import Routers from './pages/Routers';
import Users from './pages/Users';
import SecuritySettings from './SecuritySettings';

const pages = {
  dashboard: { title: 'Dashboard', icon: LayoutGrid },
  overview: { title: 'Ranking', icon: LayoutDashboard },
  clients: { title: 'Por usuário', icon: Monitor },
  site: { title: 'Por site', icon: Globe },
  performance: { title: 'Desempenho', icon: Gauge },
  blocks: { title: 'Bloqueados', icon: ShieldBan },
  companies: { title: 'Empresas', icon: Building2 },
  routers: { title: 'Equipamentos', icon: RouterIcon },
  users: { title: 'Usuários', icon: UsersRound },
};

function parseHash() {
  const raw = location.hash.slice(1);
  const split = raw.indexOf('?');
  return { key: split < 0 ? raw : raw.slice(0, split), params: new URLSearchParams(split < 0 ? '' : raw.slice(split + 1)) };
}

function currentPage() {
  const { key } = parseHash();
  return Object.hasOwn(pages, key) ? key : 'dashboard';
}

const ranges = ['24h', '7d', '30d', 'custom'];
const isDate = (value) => /^\d{4}-\d{2}-\d{2}$/.test(value ?? '');

const isTime = (value) => /^([01]\d|2[0-3]):[0-5]\d$/.test(value ?? '');

// Reads the filters a page keeps in its hash (#key?range=7d&...). Without params the current state is kept.
function filtersFromHash(page, base) {
  const { key, params } = parseHash();
  if (key !== page || !params.size) return base;
  const range = params.get('range');
  const next = {
    ...base,
    range: ranges.includes(range) ? range : base.range,
    from: isDate(params.get('from')) ? params.get('from') : base.from,
    to: isDate(params.get('to')) ? params.get('to') : base.to,
  };
  if (page === 'site') next.site = (params.get('domain') ?? '').trim().toLowerCase().slice(0, 253);
  if (page === 'dashboard' || page === 'clients') {
    const both = isTime(params.get('hourFrom')) && isTime(params.get('hourTo'));
    next.hourFrom = both ? params.get('hourFrom') : '';
    next.hourTo = both ? params.get('hourTo') : '';
  }
  if (page === 'performance' || page === 'clients') next.client = (params.get('client') ?? '').slice(0, 256);
  if (page === 'clients') next.day = isDate(params.get('day')) ? params.get('day') : '';
  return next;
}
const siteFiltersFromHash = (base) => filtersFromHash('site', base);

function siteHash({ site, range, from, to }) {
  return `#site${queryString({ domain: site, range, ...(range === 'custom' ? { from, to } : {}) })}`.replace(/\?$/, '');
}

function pageHash(page, { range, from, to, client, hourFrom, hourTo, day }) {
  const custom = range === 'custom' ? { from, to } : {};
  const hours = (page === 'dashboard' || page === 'clients') && isTime(hourFrom) && isTime(hourTo) && hourFrom !== hourTo ? { hourFrom, hourTo } : {};
  return `#${page}${queryString({ range, ...custom, ...hours, ...(page === 'performance' || page === 'clients' ? { client } : {}), ...(page === 'clients' && isDate(day) ? { day } : {}) })}`;
}

function initialFilters() {
  const today = new Intl.DateTimeFormat('en-CA', { timeZone: 'America/Sao_Paulo', year: 'numeric', month: '2-digit', day: '2-digit' }).format(new Date());
  return { range: '24h', client: '', site: '', from: today, to: today, hourFrom: '', hourTo: '', day: '' };
}

function Shell({ session, onLoggedOut, onAuthenticated }) {
  const [security,setSecurity]=useState(false);
  const [page, setPage] = useState(currentPage);
  const [menuOpen, setMenuOpen] = useState(false);
  const [filters, setFilters] = useState(initialFilters);
  const [clientFilters, setClientFilters] = useState(() => filtersFromHash('clients', initialFilters()));
  const [dashboardFilters, setDashboardFilters] = useState(() => filtersFromHash('dashboard', initialFilters()));
  const [performanceFilters, setPerformanceFilters] = useState(() => filtersFromHash('performance', initialFilters()));
  const [siteFilters, setSiteFilters] = useState(() => siteFiltersFromHash(initialFilters()));
  const [revision, setRevision] = useState(0);
  const [block, setBlock] = useState(null);
  const [manual, setManual] = useState(false);
  const [busy, setBusy] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [blockError, setBlockError] = useState(null);
  const [actionError, setActionError] = useState(null);
  const [toast, setToast] = useState(null);
  const menuButton = useRef(null);
  const sidebar = useRef(null);
  const lastObservedSuccess = useRef(null);
  const admin = session.user.role === 'admin';
  const companyMember = session.user.role === 'company_member';
  const dnsUser = !companyMember;
  const canAccessPage = (key) => {
    if (companyMember) return key === 'routers';
    if (admin) return true;
    return !['companies', 'routers', 'users'].includes(key);
  };
  const activePage = companyMember ? 'routers' : canAccessPage(page) ? page : 'dashboard';
  const dnsPage = dnsUser && !['companies', 'routers', 'users'].includes(activePage);
  const statusResource = useResource(dnsUser ? '/status' : null, revision, 15000);
  const clientsResource = useResource(dnsUser ? '/clients' : null, revision, 30000);
  const blocksResource = useResource(dnsUser ? '/blocks' : null, revision, 30000);
  const status = statusResource.data;
  const connected = status?.resolver.connected;
  const blocked = new Set((blocksResource.data?.items ?? []).map((item) => item.domain));
  const changed = () => setRevision((value) => value + 1);

  useEffect(()=>{let last=0;const activity=()=>{if(Date.now()-last<60000)return;last=Date.now();api('/auth/activity',{method:'POST',body:{}}).catch(()=>{});};window.addEventListener('pointerdown',activity);window.addEventListener('keydown',activity);return()=>{window.removeEventListener('pointerdown',activity);window.removeEventListener('keydown',activity);};},[]);

  useEffect(() => {
    if (status?.sync.lastSuccess && status.sync.lastSuccess !== lastObservedSuccess.current) {
      lastObservedSuccess.current = status.sync.lastSuccess;
      changed();
    }
  }, [status?.sync.lastSuccess]);
  useEffect(() => {
    const onHash = () => { setPage(currentPage()); setSiteFilters(siteFiltersFromHash); setClientFilters((base) => filtersFromHash('clients', base)); setDashboardFilters((base) => filtersFromHash('dashboard', base)); setPerformanceFilters((base) => filtersFromHash('performance', base)); setMenuOpen(false); };
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);
  useEffect(() => {
    if (!toast) return;
    const timer = setTimeout(() => setToast(null), 5000);
    return () => clearTimeout(timer);
  }, [toast]);
  useEffect(() => {
    if (!menuOpen) return;
    const oldOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    sidebar.current?.querySelector('nav a')?.focus();
    const onKey = (event) => {
      if (event.key === 'Escape') { event.preventDefault(); setMenuOpen(false); menuButton.current?.focus(); }
      if (event.key === 'Tab') {
        const controls = [...sidebar.current.querySelectorAll('a, button:not(:disabled)')].filter((element) => element.getClientRects().length);
        const first = controls[0], last = controls.at(-1);
        if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last?.focus(); }
        else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first?.focus(); }
      }
    };
    document.addEventListener('keydown', onKey);
    return () => { document.body.style.overflow = oldOverflow; document.removeEventListener('keydown', onKey); };
  }, [menuOpen]);

  function changeSiteFilters(next) { setSiteFilters(next); history.replaceState(null, '', siteHash(next)); }
  function changeDashboardFilters(next) { setDashboardFilters(next); history.replaceState(null, '', pageHash('dashboard', next)); }
  function changeClientFilters(next) { setClientFilters(next); history.replaceState(null, '', pageHash('clients', next)); }
  function changePerformanceFilters(next) { setPerformanceFilters(next); history.replaceState(null, '', pageHash('performance', next)); }
  function closeMenu() { setMenuOpen(false); menuButton.current?.focus(); }
  function onNavigate() { setMenuOpen(false); requestAnimationFrame(() => document.getElementById('main-content')?.focus()); }
  function openBlock(item) { setBlockError(null); setBlock(item); }
  function openManual() { setBlockError(null); setManual(true); }
  async function applyBlock(item = block) {
    setBusy(true); setBlockError(null);
    try {
      const removing = item.action === 'unblock';
      const result = await api('/blocks', { method: removing ? 'DELETE' : 'POST', body: { domain: item.domain, ...(removing ? { rule: item.rule } : {}) } });
      setToast(!result.confirmed ? 'Regra salva. Confirmação pendente.' : removing ? result.stillBlocked ? 'Regra removida; domínio ainda bloqueado.' : `${item.domain} desbloqueado.` : `${item.domain} bloqueado.`);
      setBlock(null); setManual(false); changed();
    } catch (failure) { setBlockError(failure); changed(); } finally { setBusy(false); }
  }
  async function refresh() {
    if (!admin || !dnsPage) { changed(); return; }
    setSyncing(true); setActionError(null);
    try { await api('/sync', { method: 'POST', body: {} }); changed(); setToast('Atualização solicitada.'); }
    catch (failure) { setActionError(failure); changed(); }
    finally { setSyncing(false); }
  }
  async function logout() {
    setActionError(null);
    try { await api('/logout', { method: 'POST', body: {} }); onLoggedOut(); }
    catch (failure) { setActionError(failure); }
  }
  const pageProps = { filters, onFilters: setFilters, clients: clientsResource.data?.items ?? [], revision, admin, onBlock: openBlock, blocked, onManual: openManual, syncedAt: status?.sync.lastSuccess ?? null };
  return <div className="app-layout">
    <a className="skip-link" href="#main-content" onClick={(event) => { event.preventDefault(); document.getElementById('main-content').focus(); }}>Pular para o conteúdo</a>
    {menuOpen ? <button className="sidebar-scrim" aria-label="Fechar menu" onClick={closeMenu}/> : null}
    <aside ref={sidebar} id="main-navigation" className={`sidebar ${menuOpen ? 'sidebar-open' : ''}`} aria-label="Menu principal">
      <div className="sidebar-brand"><Logo/><button className="icon-button mobile-menu-close" aria-label="Fechar menu" onClick={closeMenu}><X size={20}/></button></div>
      <nav>{Object.entries(pages).filter(([key]) => canAccessPage(key)).map(([key, item]) => <a href={`#${key}`} key={key} className={`nav-link ${activePage === key ? 'nav-link-active' : ''}`} aria-current={activePage === key ? 'page' : undefined} onClick={onNavigate}><item.icon size={19}/><span>{item.title}</span></a>)}</nav>
      <div className="sidebar-bottom"><div className="sidebar-user"><span className="profile-avatar">{session.user.name.slice(0, 2).toUpperCase()}</span><div><strong>{session.user.name}</strong><span>{roleLabel(session.user.role)}</span></div><button className="icon-button" onClick={logout} aria-label="Sair do painel" title="Sair"><LogOut size={18}/></button></div></div>
    </aside>
    <div className="workspace">
      <header className="topbar"><button ref={menuButton} className="icon-button mobile-menu-button" aria-label="Abrir menu" aria-expanded={menuOpen} aria-controls="main-navigation" onClick={() => setMenuOpen(true)}><Menu size={22}/></button><span className="workspace-name">{companyMember ? 'Equipamentos' : 'Minha rede'}</span><div className="topbar-end"><button className="button button-secondary" onClick={()=>setSecurity(true)}>Segurança</button><ThemeToggle/>{dnsUser ? <span className="topbar-protection"><span className={`status-dot ${connected && status?.resolver.protectionEnabled ? 'status-green' : 'status-amber'}`}/>{!status ? 'Conectando…' : connected ? status.resolver.protectionEnabled ? 'Proteção ligada' : 'Proteção desligada' : 'Sem conexão'}</span> : null}<span className="topbar-avatar" title={session.user.name}>{session.user.name.slice(0, 1).toUpperCase()}</span></div></header>
      <main id="main-content" className="main-content" tabIndex={-1}>
        <div className="page-heading"><h1>{pages[activePage].title}</h1><button className="button button-secondary refresh-button" onClick={refresh} disabled={dnsPage && (syncing || status?.sync.running)}><RefreshCw size={16} className={dnsPage && (syncing || status?.sync.running) ? 'spin' : undefined}/>{dnsPage && (syncing || status?.sync.running) ? 'Atualizando…' : 'Atualizar'}</button></div>
        <ErrorBox error={actionError}/>{dnsUser ? <ErrorBox error={statusResource.error} onRetry={statusResource.retry}/> : null}
        {dnsUser && ['overview', 'clients', 'performance'].includes(activePage) ? <ErrorBox error={clientsResource.error ? 'Não foi possível carregar os dispositivos.' : null} onRetry={clientsResource.retry}/> : null}
        {dnsUser && status && (!connected || status.sync.lastError) ? <div className="alert alert-warning" role="status"><Info size={18}/><span>{!connected ? 'resolvedor DNS indisponível. Exibindo histórico.' : 'Falha ao atualizar. Tente novamente.'}</span></div> : null}
        {dnsUser && status && !status.sync.complete ? <div className="sync-notice" role="status"><Activity size={17}/><span>{status.sync.running ? 'Atualizando consultas…' : 'Atualização pendente.'}</span></div> : null}
        {activePage === 'dashboard' ? <Dashboard {...pageProps} filters={dashboardFilters} onFilters={changeDashboardFilters}/> : activePage === 'overview' ? <Overview {...pageProps}/> : activePage === 'site' ? <Sites {...pageProps} filters={siteFilters} onFilters={changeSiteFilters}/> : activePage === 'performance' ? <Performance {...pageProps} filters={performanceFilters} onFilters={changePerformanceFilters}/> : activePage === 'clients' ? <Clients {...pageProps} filters={clientFilters} onFilters={changeClientFilters} clientsLoading={clientsResource.loading} onChanged={changed} notify={setToast}/> : activePage === 'blocks' ? <Blocks {...pageProps} blocksResource={blocksResource}/> : activePage === 'companies' ? <Companies currentUser={session.user} revision={revision} onChanged={changed} notify={setToast}/> : activePage === 'routers' ? <Routers currentUser={session.user} revision={revision} onChanged={changed} notify={setToast}/> : <Users currentUser={session.user} revision={revision} onChanged={changed} notify={setToast}/>}
        {dnsUser ? <footer className="workspace-footer"><details className="data-details"><summary><Info size={13}/>{status?.sync.running ? 'Atualizando…' : status?.sync.lastSuccess ? `Atualizado ${dateTime(status.sync.lastSuccess)}` : 'Sobre os dados'}</summary><div><p>Consultas DNS, não visitas a páginas. Horários de Brasília.</p><p>{status?.sync.oldestQuery ? `Histórico desde ${dateTime(status.sync.oldestQuery)}. ` : ''}Retenção: {status?.retentionDays ?? 90} dias.</p>{status?.sync.gaps?.map((gap) => <p key={gap}>{gap}</p>)}{status?.sync.lastError || status?.resolver.error ? <p>{status.sync.lastError || status.resolver.error}</p> : null}</div></details></footer> : null}
      </main>
    </div>
    {security?<SecuritySettings onAuthenticated={onAuthenticated} currentUser={session.user} onClose={()=>setSecurity(false)} onLoggedOut={onLoggedOut}/>:null}
    {toast ? <div className="toast" role="status"><Check size={18}/><span>{toast}</span><button className="icon-button" aria-label="Fechar aviso" onClick={() => setToast(null)}><X size={16}/></button></div> : null}
    {dnsUser && block ? <BlockDialog item={block} onClose={() => setBlock(null)} onConfirm={applyBlock} busy={busy} error={blockError}/> : null}
    {dnsUser && manual ? <Modal title="Bloquear domínio" onClose={() => setManual(false)} busy={busy}><form className="form-stack" onSubmit={(event) => { event.preventDefault(); const domain = new FormData(event.currentTarget).get('domain').trim().toLowerCase(); setManual(false); openBlock({ domain, action: 'block' }); }}><label>Domínio<input name="domain" placeholder="exemplo.com.br" required maxLength={253} autoComplete="off" autoCapitalize="none" spellCheck="false" disabled={busy} aria-describedby="manual-domain-hint"/></label><span className="standalone-hint" id="manual-domain-hint">Inclui subdomínios.</span><ErrorBox error={blockError}/><div className="modal-actions"><button type="button" className="button button-secondary" onClick={() => setManual(false)} disabled={busy}>Cancelar</button><button className="button button-primary" disabled={busy}>Continuar</button></div></form></Modal> : null}
  </div>;
}

export default function App() {
  const [session, updateSession] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  function accept(next) { setSession(next); updateSession(next); setError(null); setLoading(false); }
  async function load() {
    setLoading(true); setError(null);
    try { accept(await api('/session')); }
    catch (failure) { setError(failure); setLoading(false); }
  }
  useEffect(() => { load(); const expired = () => { setSession(null); updateSession({ user: null, setupRequired: false }); }; window.addEventListener('session-expired', expired); return () => window.removeEventListener('session-expired', expired); }, []);
  if (loading) return <div className="boot-screen"><Logo/><Loading label="Carregando…"/></div>;
  if (error) return <div className="boot-screen"><Logo/><ErrorBox error={error} onRetry={load}/></div>;
  return session?.user ? <Shell session={session} onAuthenticated={accept} onLoggedOut={() => accept({ user: null, setupRequired: false })}/> : <Auth setup={session?.setupRequired} onAuthenticated={accept}/>;
}
