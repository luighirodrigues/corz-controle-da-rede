import { useState } from 'react';
import { LoaderCircle, Pencil, Plus, Trash2, UsersRound } from 'lucide-react';
import { api, dateTime, roleLabel } from '../api';
import { useResource } from '../hooks';
import { Empty, ErrorBox, Loading, Modal } from '../components';

function UserForm({ user, lastAdmin, onClose, onSaved }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  async function submit(event) {
    event.preventDefault();
    const body = Object.fromEntries(new FormData(event.currentTarget));
    if (!body.password) delete body.password;
    if (lastAdmin && user?.role === 'admin') body.role = 'admin';
    setBusy(true); setError(null);
    try {
      await api(user ? `/users/${user.id}` : '/users', { method: user ? 'PATCH' : 'POST', body });
      onSaved(user ? 'Usuário atualizado.' : 'Usuário criado.');
    } catch (failure) { setError(failure); setBusy(false); }
  }
  return <Modal title={user ? 'Editar usuário' : 'Criar usuário'} onClose={onClose} busy={busy}><form onSubmit={submit} className="form-stack user-form">
    <label>Nome<input name="name" defaultValue={user?.name || ''} required maxLength={80} autoComplete="off" placeholder="Nome da pessoa"/></label>
    <label>Usuário<input name="username" defaultValue={user?.username || ''} required minLength={3} maxLength={40} pattern="[a-zA-Z0-9._-]+" autoCapitalize="none" spellCheck="false" autoComplete="off" placeholder="nome.sobrenome"/></label>
    <label>Perfil<select name="role" defaultValue={user?.role || 'viewer'} disabled={lastAdmin && user?.role === 'admin'}><option value="viewer">Somente leitura</option><option value="admin">Administrador</option></select><span className="field-hint">{lastAdmin && user?.role === 'admin' ? 'Esta é a última conta de administrador. Crie outra antes de mudar o perfil.' : 'Administradores gerenciam bloqueios e usuários. Leitores consultam os dados.'}</span></label>
    <label>{user ? 'Nova senha (opcional)' : 'Senha'}<input name="password" type="password" required={!user} minLength={10} maxLength={128} autoComplete="new-password" placeholder={user ? 'Deixe em branco para manter' : 'Pelo menos 10 caracteres'}/></label>
    {user ? <p className="hint">Alterar a senha ou o perfil encerra as sessões ativas desse usuário.</p> : null}
    <ErrorBox error={error}/><div className="modal-actions"><button type="button" className="button button-secondary" onClick={onClose} disabled={busy}>Cancelar</button><button className="button button-primary" disabled={busy}>{busy ? <><LoaderCircle className="spin" size={16}/>Salvando…</> : user ? 'Salvar alterações' : 'Criar usuário'}</button></div>
  </form></Modal>;
}

export default function Users({ currentUser, revision, onChanged, notify }) {
  const resource = useResource('/users', revision);
  const [editor, setEditor] = useState(null);
  const [deleting, setDeleting] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const users = resource.data?.items ?? [];
  const lastAdmin = users.filter((user) => user.role === 'admin').length === 1;
  async function remove() {
    setBusy(true); setError(null);
    try {
      await api(`/users/${deleting.id}`, { method: 'DELETE' });
      setDeleting(null); onChanged(); notify('Usuário removido.');
    } catch (failure) { setError(failure); } finally { setBusy(false); }
  }
  return <>
    <section className="panel"><div className="list-toolbar"><div><h2>Acesso ao painel</h2><p className="toolbar-description">Defina quem pode consultar e gerenciar a rede.</p></div><button className="button button-primary" onClick={() => setEditor({})}><Plus size={17}/>Criar usuário</button></div><ErrorBox error={resource.error} onRetry={resource.retry}/>
      {!resource.data && resource.loading ? <Loading/> : resource.data ? users.length ? <div className="table-scroll"><table className="data-table users-table"><thead><tr><th>Usuário</th><th>Perfil</th><th>Criado em</th><th className="align-right">Ações</th></tr></thead><tbody>{users.map((user) => <tr key={user.id}><td><div className="user-cell"><span className="user-avatar">{user.name.slice(0, 2).toUpperCase()}</span><div><strong>{user.name}{user.id === currentUser.id ? <span className="you-label">Você</span> : null}</strong><span>@{user.username}</span></div></div></td><td><span className={`badge ${user.role === 'admin' ? 'badge-blue' : 'badge-neutral'}`}>{roleLabel(user.role)}</span></td><td className="date-cell">{dateTime(user.createdAt)}</td><td className="align-right"><div className="row-actions"><button className="icon-button" aria-label={`Editar ${user.name}`} onClick={() => setEditor(user)}><Pencil size={16}/></button><button className="icon-button icon-button-danger" aria-label={`Remover ${user.name}`} disabled={user.id === currentUser.id || lastAdmin && user.role === 'admin'} title={user.id === currentUser.id ? 'Você não pode remover sua própria conta.' : lastAdmin && user.role === 'admin' ? 'O painel precisa de pelo menos um administrador.' : 'Remover usuário'} onClick={() => { setError(null); setDeleting(user); }}><Trash2 size={16}/></button></div></td></tr>)}</tbody></table></div> : <Empty title="Nenhum usuário encontrado" icon={UsersRound}/> : null}
    </section><div className="permission-explainer"><div><span className="badge badge-blue">Administrador</span><p>Consulta os dados, bloqueia domínios e gerencia as contas do painel.</p></div><div><span className="badge badge-neutral">Somente leitura</span><p>Acompanha consultas e bloqueios, sem permissão para fazer alterações.</p></div></div>
    {editor ? <UserForm user={editor.id ? editor : null} lastAdmin={lastAdmin} onClose={() => setEditor(null)} onSaved={(message) => { setEditor(null); onChanged(); notify(message); }}/ > : null}
    {deleting ? <Modal title="Remover usuário" onClose={() => setDeleting(null)} busy={busy}><p className="modal-description">Remover <strong>{deleting.name}</strong> (@{deleting.username})? A conta perderá acesso ao painel e suas sessões serão encerradas.</p><ErrorBox error={error}/><div className="modal-actions"><button className="button button-secondary" onClick={() => setDeleting(null)} disabled={busy}>Cancelar</button><button className="button button-danger" onClick={remove} disabled={busy}>{busy ? 'Removendo…' : 'Remover usuário'}</button></div></Modal> : null}
  </>;
}
