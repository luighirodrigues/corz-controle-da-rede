import { useState } from 'react';
import { ArrowRight, Eye, EyeOff, LoaderCircle } from 'lucide-react';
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
    <section className="auth-panel"><Logo/><div className="auth-form-wrap"><h1>{setup ? 'Criar administrador' : 'Entrar'}</h1>
      <form onSubmit={submit} className="form-stack">
        {setup ? <><label>Token de instalação<input name="token" type="password" autoComplete="off" required placeholder="Token definido no servidor"/></label><label>Seu nome<input name="name" autoComplete="name" required maxLength={80} placeholder="Como você quer ser chamado"/></label></> : null}
        <label>Usuário<input name="username" autoComplete="username" required minLength={3} maxLength={40} pattern="[a-zA-Z0-9._-]+" autoCapitalize="none" spellCheck="false" placeholder="Seu nome de usuário"/></label>
        <label>Senha<div className="password-field"><input name="password" type={visible ? 'text' : 'password'} autoComplete={setup ? 'new-password' : 'current-password'} required minLength={setup ? 10 : undefined} maxLength={128} placeholder={setup ? 'Pelo menos 10 caracteres' : 'Sua senha'}/><button type="button" className="icon-button" aria-label={visible ? 'Ocultar senha' : 'Mostrar senha'} onClick={() => setVisible(!visible)}>{visible ? <EyeOff size={18}/> : <Eye size={18}/>}</button></div></label>
        <ErrorBox error={error}/>
        <button className="button button-primary auth-submit" disabled={busy}>{busy ? <><LoaderCircle className="spin" size={17}/>Entrando…</> : <>{setup ? 'Criar conta' : 'Entrar'}<ArrowRight size={17}/></>}</button>
      </form>{setup ? <p className="auth-note">Use o token definido no servidor.</p> : null}
    </div></section>
  </main>;
}
