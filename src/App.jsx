import { useEffect, useRef, useState } from 'react';
import { Activity, Check, ChevronRight, Globe, LayoutDashboard, LoaderCircle, LogOut, Menu, Plus, RefreshCw, ShieldBan, UsersRound, X, Wifi, Info } from 'lucide-react';
import { api, dateTime, roleLabel, setSession } from './api';
import { useResource } from './hooks';
import Auth from './Auth';
import { BlockDialog, ErrorBox, Loading, Logo, Modal } from './components';
import Overview from './pages/Overview';
import Domains from './pages/Domains';
import Blocks from './pages/Blocks';
import Users from './pages/Users';

const pages = {
  overview: { title: 'Visão geral', description: 'Acompanhe o que acontece na sua rede.', icon: LayoutDashboard },
  domains: { title: 'Domínios', description: 'Explore as consultas e escolha o que bloquear.', icon: Globe },
  blocks: { title: 'Bloqueados', description: 'Gerencie os domínios que sua rede pode acessar.', icon: ShieldBan },
  users: { title: 'Usuários', description: 'Organize os acessos e as permissões do painel.', icon: UsersRound },
};

function initialFilters() {
  const today = new Intl.DateTimeFormat('en-CA', { timeZone: 'America/Sao_Paulo', year: 'numeric', month: '2-digit', day: '2-digit' }).format(new Date());
  return { range: '24h', client: '', from: today, to: today };
}

function Shell({ session, onLoggedOut }) {
  const [page, setPage] = useState(() => Object.hasOwn(pages, location.hash.slice(1)) ? location.hash.slice(1) : 'overview');
  const [menuOpen, setMenuOpen] = useState(false);
  const [filters, setFilters] = useState(initialFilters);
  const [revision, setRevision] = useState(0);
  const [block, setBlock] = useState(null);
  const [manual, setManual] = useState(false);
  const [busy, setBusy] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [blockError, setBlockError] = useState(null);
  const [actionError, setActionError] = useState(null);
  const [toast, setToast] = useState(null);
  const admin = session.user.role === 'admin';
  const activePage = page === 'users' && !admin ? 'overview' : page;
  const statusResource = useResource('/status', revision, 15000);
  const clientsResource = useResource('/clients', revision, 30000);
  const blocksResource = useResource('/blocks', revision, 30000);
  const status = statusResource.data;
  const lastObservedSuccess = useRef(null);
  const connected = status?.adguard.connected;
  const blocked = new Set((blocksResource.data?.items ?? []).map((item) => item.domain));
  const changed = () => setRevision((value) => value + 1);
  useEffect(() => {
    if (status?.sync.lastSuccess && status.sync.lastSuccess !== lastObservedSuccess.current) {
      lastObservedSuccess.current = status.sync.lastSuccess;
      changed();
    }
  }, [status?.sync.lastSuccess]);
  useEffect(() => {
    const onHash = () => {
      const next = location.hash.slice(1);
      setPage(Object.hasOwn(pages, next) ? next : 'overview');
      setMenuOpen(false);
    };
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);
  useEffect(() => {
    if (!toast) return;
    const timer = setTimeout(() => setToast(null), 7000);
    return () => clearTimeout(timer);
  }, [toast]);
  function navigate(next) { location.hash = next; setPage(next); setMenuOpen(false); }
  function openBlock(item) { setBlockError(null); setBlock(item); }
  async function applyBlock() {
    setBusy(true); setBlockError(null);
    try {
      const result = await api('/blocks', { method: block.action === 'unblock' ? 'DELETE' : 'POST', body: { domain: block.domain, ...(block.action === 'unblock' ? { rule: block.rule } : {}) } });
      setToast(result.message || (result.confirmed ? 'Alteração confirmada no AdGuard.' : 'Regra salva. A confirmação ainda está pendente.'));
      setBlock(null); changed();
    } catch (failure) { setBlockError(failure); changed(); } finally { setBusy(false); }
  }
  async function refresh() {
    if (!admin) { changed(); return; }
    setSyncing(true); setActionError(null);
    try { await api('/sync', { method: 'POST', body: {} }); changed(); setToast('Sincronização solicitada. Acompanhe a atualização no rodapé.'); }
    catch (failure) { setActionError(failure); changed(); }
    finally { setSyncing(false); }
  }
  async function logout() {
    setActionError(null);
    try { await api('/logout', { method: 'POST', body: {} }); onLoggedOut(); }
    catch (failure) { setActionError(failure); }
  }
  const pageProps = { filters, onFilters: setFilters, clients: clientsResource.data?.items ?? [], revision, admin, onBlock: openBlock, blocked, onManual: () => setManual(true) };
  return <div className="app-layout">
    <a className="skip-link" href="#main-content" onClick={(event) => { event.preventDefault(); document.getElementById('main-content').focus(); }}>Pular para o conteúdo</a>
    {menuOpen ? <button className="sidebar-scrim" aria-label="Fechar menu" onClick={() => setMenuOpen(false)}/> : null}
    <aside id="main-navigation" className={`sidebar ${menuOpen ? 'sidebar-open' : ''}`} aria-label="Menu principal"><div className="sidebar-brand"><Logo/><button className="icon-button mobile-menu-close" aria-label="Fechar menu" onClick={() => setMenuOpen(false)}><X size={20}/></button></div><div className="network-label"><span className="network-label-icon"><Wifi size={16}/></span><span>Minha rede</span></div><nav>{Object.entries(pages).filter(([key]) => admin || key !== 'users').map(([key, item]) => <a href={`#${key}`} key={key} className={`nav-link ${activePage === key ? 'nav-link-active' : ''}`} aria-current={activePage === key ? 'page' : undefined} onClick={() => setMenuOpen(false)}><item.icon size={19}/><span>{item.title}</span>{activePage === key ? <ChevronRight size={15}/> : null}</a>)}</nav>
      <div className="sidebar-bottom"><div className="sidebar-connection"><span className={`status-dot ${connected ? 'status-green' : status ? 'status-amber' : ''}`}/><div><strong>{connected ? 'AdGuard conectado' : status ? 'AdGuard indisponível' : 'Conectando ao AdGuard'}</strong><span>{connected ? status.adguard.protectionEnabled ? 'Proteção por DNS ligada' : 'Proteção por DNS desligada' : 'Consulte o estado no painel'}</span></div></div><div className="sidebar-user"><span className="profile-avatar">{session.user.name.slice(0, 2).toUpperCase()}</span><div><strong>{session.user.name}</strong><span>{roleLabel(session.user.role)}</span></div><button className="icon-button" onClick={logout} aria-label="Sair do painel" title="Sair do painel"><LogOut size={18}/></button></div></div>
    </aside>
    <div className="workspace"><header className="topbar"><button className="icon-button mobile-menu-button" aria-label="Abrir menu" aria-expanded={menuOpen} aria-controls="main-navigation" onClick={() => setMenuOpen(true)}><Menu size={22}/></button><div className="breadcrumb"><span>Minha rede</span><ChevronRight size={14}/><strong>{pages[activePage].title}</strong></div><div className="topbar-end"><span className="topbar-protection"><span className={`status-dot ${connected && status?.adguard.protectionEnabled ? 'status-green' : 'status-amber'}`}/>{!status ? 'Verificando proteção' : connected ? status.adguard.protectionEnabled ? 'Proteção ligada' : 'Proteção desligada' : 'Sem conexão'}</span><span className="topbar-avatar" title={session.user.name}>{session.user.name.slice(0, 1).toUpperCase()}</span></div></header>
      <main id="main-content" className="main-content" tabIndex={-1}><div className="page-heading"><div><h1>{pages[activePage].title}</h1><p>{pages[activePage].description}</p></div><button className="button button-secondary refresh-button" onClick={refresh} disabled={syncing || status?.sync.running}><RefreshCw size={16} className={syncing || status?.sync.running ? 'spin' : undefined}/>{syncing || status?.sync.running ? 'Sincronizando…' : 'Atualizar dados'}</button></div>
        <ErrorBox error={actionError}/><ErrorBox error={statusResource.error} onRetry={statusResource.retry}/>
        {activePage === 'overview' || activePage === 'domains' ? <ErrorBox error={clientsResource.error ? `Não foi possível atualizar os dispositivos: ${clientsResource.error.message}` : null} onRetry={clientsResource.retry}/> : null}
        {status && (!connected || status.sync.lastError) ? <div className="alert alert-warning" role="status"><Info size={19}/><div>{!connected ? 'O AdGuard está indisponível. Você pode consultar o histórico já importado.' : 'A última sincronização não foi concluída.'}<span>{status.sync.lastError || status.adguard.error}</span></div></div> : null}
        {status && !status.sync.complete ? <div className="sync-notice" role="status"><Activity size={17}/><span>{status.sync.running ? 'Importando o histórico disponível. Os dados podem estar incompletos.' : 'A importação inicial ainda não terminou. Atualize os dados para continuar.'}</span></div> : null}
        {status?.sync.gaps?.length ? <div className="alert alert-warning"><Info size={18}/><div>{status.sync.gaps.join(' ')}</div></div> : null}
        {activePage === 'overview' ? <Overview {...pageProps} navigate={navigate}/> : activePage === 'domains' ? <Domains {...pageProps}/> : activePage === 'blocks' ? <Blocks {...pageProps} blocksResource={blocksResource}/> : <Users currentUser={session.user} revision={revision} onChanged={changed} notify={setToast}/>}
        <footer className="workspace-footer"><span><span className={`status-dot ${status?.sync.lastSuccess && !status?.sync.lastError ? 'status-green' : 'status-amber'}`}/>{status?.sync.running ? 'Sincronização em andamento' : status?.sync.lastSuccess ? `Última sincronização: ${dateTime(status.sync.lastSuccess)}` : 'Aguardando a primeira sincronização'}</span><span>{status?.sync.oldestQuery ? `Histórico desde ${dateTime(status.sync.oldestQuery)} · ` : ''}Retenção de {status?.retentionDays ?? 90} dias</span></footer>
      </main>
    </div>
    {toast ? <div className="toast" role="status"><Check size={18}/><span>{toast}</span><button className="icon-button" aria-label="Fechar aviso" onClick={() => setToast(null)}><X size={16}/></button></div> : null}
    {block ? <BlockDialog item={block} onClose={() => setBlock(null)} onConfirm={applyBlock} busy={busy} error={blockError}/> : null}
    {manual ? <Modal title="Bloquear domínio" onClose={() => setManual(false)}><form className="form-stack" onSubmit={(event) => { event.preventDefault(); const domain = new FormData(event.currentTarget).get('domain').trim().toLowerCase(); setManual(false); openBlock({ domain, action: 'block' }); }}><p className="modal-description">Informe o domínio que você quer bloquear para a rede.</p><label>Domínio<input name="domain" placeholder="exemplo.com.br" required maxLength={253} autoComplete="off" autoCapitalize="none" spellCheck="false"/><span className="field-hint">Digite só o domínio, sem https:// ou caminho de página.</span></label><div className="modal-actions"><button type="button" className="button button-secondary" onClick={() => setManual(false)}>Cancelar</button><button className="button button-primary"><Plus size={16}/>Continuar</button></div></form></Modal> : null}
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
  if (loading) return <div className="boot-screen"><Logo/><Loading label="Abrindo seu painel…"/></div>;
  if (error) return <div className="boot-screen"><Logo/><ErrorBox error={error} onRetry={load}/></div>;
  return session?.user ? <Shell session={session} onLoggedOut={() => accept({ user: null, setupRequired: false })}/> : <Auth setup={session?.setupRequired} onAuthenticated={accept}/>;
}
