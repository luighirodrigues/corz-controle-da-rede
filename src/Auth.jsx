import { useState } from 'react';
import { ArrowRight, Eye, EyeOff, LoaderCircle, ShieldCheck, LockKeyhole, Network } from 'lucide-react';
import { api } from './api';
import { ErrorBox, Logo } from './components';

export default function Auth({ setup, onAuthenticated }) {
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const [visible, setVisible] = useState(false);
  async function submit(event) {
    event.preventDefault();
    const form = Object.fromEntries(new FormData(event.currentTarget));
    setBusy(true); setError(null);
    try {
      const session = await api(setup ? '/setup' : '/login', { method: 'POST', body: form });
      onAuthenticated(session);
    } catch (failure) { setError(failure); } finally { setBusy(false); }
  }
  return <main className="auth-layout">
    <section className="auth-story"><Logo/><div className="auth-story-body"><span className="auth-network" aria-hidden="true"><Network size={66} strokeWidth={1}/></span><h1>Sua rede.<br/>Sob seu controle.</h1><p>Entenda as consultas da sua rede e escolha quais domínios podem fazer parte dela.</p><div className="auth-features"><span><ShieldCheck size={18}/> Bloqueio de domínios</span><span><LockKeyhole size={18}/> Acesso com permissões</span></div></div><span className="auth-story-footer">Corz · Controle da rede</span></section>
    <section className="auth-panel"><div className="auth-mobile-brand"><Logo/></div><div className="auth-form-wrap"><span className="auth-lock"><LockKeyhole size={23}/></span><h2>{setup ? 'Vamos preparar seu painel' : 'Acesse seu painel'}</h2><p className="auth-intro">{setup ? 'Crie a conta de administrador para começar.' : 'Entre com sua conta para acompanhar a rede.'}</p>
      <form onSubmit={submit} className="form-stack">
        {setup ? <><label>Token de instalação<input name="token" type="password" autoComplete="off" required placeholder="Token definido no servidor"/></label><label>Seu nome<input name="name" autoComplete="name" required maxLength={80} placeholder="Como você quer ser chamado"/></label></> : null}
        <label>Usuário<input name="username" autoComplete="username" required minLength={3} maxLength={40} pattern="[a-zA-Z0-9._-]+" autoCapitalize="none" spellCheck="false" placeholder="Seu nome de usuário"/></label>
        <label>Senha<div className="password-field"><input name="password" type={visible ? 'text' : 'password'} autoComplete={setup ? 'new-password' : 'current-password'} required minLength={setup ? 10 : undefined} maxLength={128} placeholder={setup ? 'Pelo menos 10 caracteres' : 'Sua senha'}/><button type="button" className="icon-button" aria-label={visible ? 'Ocultar senha' : 'Mostrar senha'} onClick={() => setVisible(!visible)}>{visible ? <EyeOff size={18}/> : <Eye size={18}/>}</button></div></label>
        <ErrorBox error={error}/>
        <button className="button button-primary auth-submit" disabled={busy}>{busy ? <><LoaderCircle className="spin" size={17}/>Entrando…</> : <>{setup ? 'Criar conta e começar' : 'Entrar no painel'}<ArrowRight size={17}/></>}</button>
      </form><p className="auth-note">{setup ? 'O token está na configuração do servidor. O cadastro inicial é encerrado após criar esta conta.' : 'O acesso é criado pelo administrador da rede.'}</p>
    </div><p className="auth-footnote">Consultas DNS mostram domínios, sem o conteúdo das páginas.</p></section>
  </main>;
}
