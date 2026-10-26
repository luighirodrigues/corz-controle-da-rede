import { useState } from "react";
import { LoaderCircle, Pencil, Plus, Trash2, UsersRound } from "lucide-react";
import { api, dateTime, roleLabel } from "../api";
import { useResource } from "../hooks";
import { Empty, ErrorBox, Loading, Modal } from "../components";

function UserForm({ user, lastAdmin, onClose, onSaved }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [issued, setIssued] = useState(null);
  async function submit(event) {
    event.preventDefault();
    const body = Object.fromEntries(new FormData(event.currentTarget));
    if (!body.password) delete body.password;
    if (lastAdmin && user?.role === "admin") body.role = "admin";
    setBusy(true);
    setError(null);
    try {
      const result = await api(user ? `/users/${user.id}` : "/users", {
        method: user ? "PATCH" : "POST",
        body,
      });
      if (result.token) {
        setIssued(result.token);
        setBusy(false);
        return;
      }
      onSaved(user ? "Usuário atualizado." : "Usuário criado.");
    } catch (failure) {
      setError(failure);
      setBusy(false);
    }
  }
  return (
    <Modal
      title={user ? "Editar usuário" : "Criar usuário"}
      onClose={onClose}
      busy={busy}
    >
      {issued ? (
        <>
          <p>
            Entregue este convite por canal verificado. Expira em 30 minutos e
            funciona uma vez. A pessoa escolhe a senha e cadastra MFA.
          </p>
          <code style={{ overflowWrap: "anywhere" }}>{issued}</code>
          <button
            className="button button-primary"
            onClick={() => onSaved("Convite criado.")}
          >
            Concluir
          </button>
        </>
      ) : (
        <form onSubmit={submit} className="form-stack user-form">
          <label>
            Nome
            <input
              name="name"
              defaultValue={user?.name || ""}
              required
              maxLength={80}
              autoComplete="off"
              placeholder="Nome da pessoa"
            />
          </label>
          <label>
            Usuário
            <input
              name="username"
              defaultValue={user?.username || ""}
              required
              minLength={3}
              maxLength={40}
              pattern="[a-zA-Z0-9._-]+"
              autoCapitalize="none"
              spellCheck="false"
              autoComplete="off"
              placeholder="nome.sobrenome"
            />
          </label>
          <label>
            Perfil
            <select
              name="role"
              defaultValue={user?.role || "viewer"}
              disabled={lastAdmin && user?.role === "admin"}
            >
              <option value="viewer">Leitor da rede inteira</option>
              <option value="admin">Administrador</option>
            </select>
            {lastAdmin && user?.role === "admin" ? (
              <span className="field-hint">Último administrador.</span>
            ) : null}
          </label>
          {user ? (
            <label>
              Estado
              <select name="status" defaultValue={user.status}>
                <option value="pending">Pendente</option>
                <option value="active">Ativo</option>
                <option value="disabled">Desativado</option>
              </select>
            </label>
          ) : (
            <p>
              O convite será mostrado uma vez. O leitor tem acesso a toda a
              rede.
            </p>
          )}
          <ErrorBox error={error} />
          <div className="modal-actions">
            <button
              type="button"
              className="button button-secondary"
              onClick={onClose}
              disabled={busy}
            >
              Cancelar
            </button>
            <button className="button button-success" disabled={busy}>
              {busy ? (
                <>
                  <LoaderCircle className="spin" size={16} />
                  Salvando…
                </>
              ) : user ? (
                "Salvar"
              ) : (
                "Criar usuário"
              )}
            </button>
          </div>
        </form>
      )}
    </Modal>
  );
}

export default function Users({ currentUser, revision, onChanged, notify }) {
  const resource = useResource("/users", revision);
  const [editor, setEditor] = useState(null);
  const [deleting, setDeleting] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [issued, setIssued] = useState(null);
  async function action(user, kind) {
    setError(null);
    try {
      const result = await api(`/users/${user.id}/${kind}`, {
        method: "POST",
        body: {},
      });
      if (result.token) setIssued(result.token);
      else notify("Sessões revogadas.");
    } catch (failure) {
      setError(failure);
    }
  }
  const users = resource.data?.items ?? [];
  const lastAdmin =
    users.filter((user) => user.role === "admin" && user.status === "active")
      .length === 1;
  async function remove() {
    setBusy(true);
    setError(null);
    try {
      await api(`/users/${deleting.id}`, { method: "DELETE" });
      setDeleting(null);
      onChanged();
      notify("Usuário removido.");
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <section className="panel">
        <div className="list-toolbar">
          <span className="count-label">
            {users.length} {users.length === 1 ? "usuário" : "usuários"}
          </span>
          <button
            className="button button-success"
            onClick={() => setEditor({})}
          >
            <Plus size={17} />
            Criar usuário
          </button>
        </div>
        <ErrorBox error={resource.error} onRetry={resource.retry} />
        <ErrorBox error={error} />
        {!resource.data && resource.loading ? (
          <Loading />
        ) : resource.data ? (
          users.length ? (
            <div className="table-scroll">
              <table className="data-table users-table">
                <thead>
                  <tr>
                    <th>Usuário</th>
                    <th>Perfil</th>
                    <th className="secondary-column">Criado em</th>
                    <th className="align-right">Ações</th>
                  </tr>
                </thead>
                <tbody>
                  {users.map((user) => (
                    <tr key={user.id}>
                      <td>
                        <div className="user-cell">
                          <span className="user-avatar">
                            {user.name.slice(0, 2).toUpperCase()}
                          </span>
                          <div>
                            <strong>
                              {user.name}
                              {user.id === currentUser.id ? (
                                <span className="you-label">Você</span>
                              ) : null}
                            </strong>
                            <span>
                              @{user.username} ·{" "}
                              {{
                                pending: "Pendente",
                                active: "Ativo",
                                disabled: "Desativado",
                              }[user.status] ?? user.status}
                            </span>
                          </div>
                        </div>
                      </td>
                      <td>
                        <span
                          className={`badge ${user.role === "admin" ? "badge-blue" : "badge-neutral"}`}
                        >
                          <span className="role-full">
                            {roleLabel(user.role)}
                          </span>
                          <span className="role-short">
                            {user.role === "admin" ? "Admin" : "Leitura"}
                          </span>
                        </span>
                      </td>
                      <td className="date-cell secondary-column">
                        {dateTime(user.createdAt)}
                      </td>
                      <td className="align-right">
                        <div className="row-actions">
                          <button
                            className="button button-secondary"
                            onClick={() =>
                              action(
                                user,
                                user.status === "pending" ? "invite" : "reset",
                              )
                            }
                          >
                            {user.status === "pending" ? "Convite" : "Reset"}
                          </button>
                          <button
                            className="button button-secondary"
                            onClick={() => action(user, "revoke")}
                          >
                            Revogar
                          </button>
                          <button
                            className="icon-button"
                            aria-label={`Editar ${user.name}`}
                            onClick={() => setEditor(user)}
                          >
                            <Pencil size={16} />
                          </button>
                          <button
                            className="icon-button icon-button-danger"
                            aria-label={`Remover ${user.name}`}
                            disabled={
                              user.id === currentUser.id ||
                              (lastAdmin && user.role === "admin")
                            }
                            title={
                              user.id === currentUser.id
                                ? "Você não pode remover sua própria conta."
                                : lastAdmin && user.role === "admin"
                                  ? "O painel precisa de pelo menos um administrador."
                                  : "Remover usuário"
                            }
                            onClick={() => {
                              setError(null);
                              setDeleting(user);
                            }}
                          >
                            <Trash2 size={16} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <Empty title="Nenhum usuário encontrado" icon={UsersRound} />
          )
        ) : null}
      </section>
      {issued ? (
        <Modal title="Token de uso único" onClose={() => setIssued(null)}>
          <p>
            Validade: 30 minutos. Entregue por canal verificado; não envie em
            URL.
          </p>
          <code style={{ overflowWrap: "anywhere" }}>{issued}</code>
        </Modal>
      ) : null}
      {editor ? (
        <UserForm
          user={editor.id ? editor : null}
          lastAdmin={lastAdmin}
          onClose={() => setEditor(null)}
          onSaved={(message) => {
            setEditor(null);
            onChanged();
            notify(message);
          }}
        />
      ) : null}
      {deleting ? (
        <Modal
          title="Remover usuário"
          onClose={() => setDeleting(null)}
          busy={busy}
        >
          <p className="modal-description">
            Remover <strong>{deleting.name}</strong> (@{deleting.username})?
          </p>
          <ErrorBox error={error} />
          <div className="modal-actions">
            <button
              className="button button-secondary"
              onClick={() => setDeleting(null)}
              disabled={busy}
            >
              Cancelar
            </button>
            <button
              className="button button-danger"
              onClick={remove}
              disabled={busy}
            >
              {busy ? "Removendo…" : "Remover"}
            </button>
          </div>
        </Modal>
      ) : null}
    </>
  );
}
