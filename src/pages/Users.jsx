import { useEffect, useId, useState } from "react";
import { Building2, LoaderCircle, Pencil, Plus, Trash2, UsersRound } from "lucide-react";
import { api, companyRoleLabel, dateTime, isReauthError, roleLabel } from "../api";
import { useResource } from "../hooks";
import { Empty, ErrorBox, Loading, Modal } from "../components";
import { ReauthModal } from "./Companies";

function UserForm({ user, currentUser, companies, lastAdmin, onClose, onSaved }) {
  const formId = useId();
  const [role, setRole] = useState(user?.role || "viewer");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [issued, setIssued] = useState(null);
  const [reauthPayload, setReauthPayload] = useState(null);

  const activeCompanies = companies.filter((company) => company.active);
  const needsCompany = !user && role === "company_member";

  async function send(body) {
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
      if (isReauthError(failure)) {
        setReauthPayload(body);
        setBusy(false);
        return;
      }
      setError(failure);
      setBusy(false);
    }
  }

  function submit(event) {
    event.preventDefault();
    const form = Object.fromEntries(new FormData(event.currentTarget));
    if (!form.password) delete form.password;
    if (lastAdmin && user?.role === "admin") form.role = "admin";
    if (form.role === "company_member" && !user) {
      form.companyId = Number(form.companyId);
    } else {
      delete form.companyId;
      delete form.companyRole;
    }
    send(form);
  }

  return (
    <>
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
                disabled={busy}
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
                pattern="[a-zA-Z0-9._\-]+"
                autoCapitalize="none"
                spellCheck="false"
                autoComplete="off"
                placeholder="nome.sobrenome"
                disabled={busy}
              />
            </label>
            <div className="field-block">
              <label htmlFor={`${formId}-role`}>Perfil</label>
              <select
                id={`${formId}-role`}
                name="role"
                value={role}
                onChange={(event) => setRole(event.target.value)}
                disabled={(lastAdmin && user?.role === "admin") || busy}
              >
                <option value="viewer">Leitor da rede inteira</option>
                <option value="company_member">Membro de empresa</option>
                <option value="admin">Administrador</option>
              </select>
              {lastAdmin && user?.role === "admin" ? (
                <span className="field-hint">Último administrador.</span>
              ) : null}
            </div>
            {needsCompany ? (
              activeCompanies.length ? (
                <>
                  <div className="field-block">
                    <label htmlFor={`${formId}-company`}>Empresa</label>
                    <select
                      id={`${formId}-company`}
                      name="companyId"
                      required
                      defaultValue={String(activeCompanies[0].id)}
                      disabled={busy}
                    >
                      {activeCompanies.map((company) => (
                        <option key={company.id} value={company.id}>
                          {company.name}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="field-block">
                    <label htmlFor={`${formId}-company-role`}>Perfil na empresa</label>
                    <select
                      id={`${formId}-company-role`}
                      name="companyRole"
                      defaultValue="viewer"
                      required
                      disabled={busy}
                    >
                      <option value="viewer">Leitor da empresa</option>
                      <option value="operator">Operador da empresa</option>
                    </select>
                  </div>
                </>
              ) : (
                <div className="alert alert-warning" role="status">
                  <span>Cadastre e ative uma empresa antes de convidar um membro.</span>
                </div>
              )
            ) : null}
            {user ? (
              <div className="field-block">
                <label htmlFor={`${formId}-status`}>Estado</label>
                <select id={`${formId}-status`} name="status" defaultValue={user.status} disabled={busy}>
                  <option value="pending">Pendente</option>
                  <option value="active">Ativo</option>
                  <option value="disabled">Desativado</option>
                </select>
              </div>
            ) : (
              <p>
                {role === "company_member"
                  ? "O convite será mostrado uma vez. O membro terá acesso apenas às empresas vinculadas."
                  : "O convite será mostrado uma vez. O leitor tem acesso a toda a rede."}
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
              <button
                className="button button-success"
                disabled={busy || (needsCompany && activeCompanies.length === 0)}
              >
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
      {reauthPayload ? (
        <ReauthModal
          currentUser={currentUser}
          onClose={() => setReauthPayload(null)}
          onReauthenticated={() => {
            const retry = reauthPayload;
            setReauthPayload(null);
            send(retry);
          }}
        />
      ) : null}
    </>
  );
}

function MembershipsModal({ user, currentUser, companies, onClose, onChanged, notify }) {
  const formId = useId();
  const [memberships, setMemberships] = useState([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [loadSeq, setLoadSeq] = useState(0);
  const [reauthAction, setReauthAction] = useState(null);

  useEffect(() => {
    const controller = new AbortController();
    async function load() {
      setLoading(true);
      setError(null);
      try {
        const results = await Promise.all(
          companies.map(async (company) => {
            const data = await api(`/companies/${company.id}/members`, {
              signal: controller.signal,
            });
            const found = (data.items ?? []).find(
              (item) => Number(item.userId) === Number(user.id),
            );
            return found ? { company, role: found.role } : null;
          }),
        );
        if (!controller.signal.aborted) {
          setMemberships(results.filter(Boolean));
          setLoading(false);
        }
      } catch (failure) {
        if (failure.name !== "AbortError" && !controller.signal.aborted) {
          setError(failure);
          setLoading(false);
        }
      }
    }
    load();
    return () => controller.abort();
  }, [companies, user.id, loadSeq]);

  const linkedIds = new Set(memberships.map((item) => item.company.id));
  const availableCompanies = companies.filter(
    (company) => company.active && !linkedIds.has(company.id),
  );

  async function saveMembership(companyId, role, message) {
    setBusy(true);
    setError(null);
    try {
      await api(`/companies/${companyId}/members/${user.id}`, {
        method: "PUT",
        body: { role },
      });
      setLoadSeq((value) => value + 1);
      onChanged();
      notify(message);
    } catch (failure) {
      if (isReauthError(failure)) {
        setReauthAction(() => () => saveMembership(companyId, role, message));
      } else {
        setError(failure);
      }
    } finally {
      setBusy(false);
    }
  }

  async function removeMembership(companyId) {
    setBusy(true);
    setError(null);
    try {
      await api(`/companies/${companyId}/members/${user.id}`, {
        method: "DELETE",
      });
      setLoadSeq((value) => value + 1);
      onChanged();
      notify("Vínculo revogado.");
    } catch (failure) {
      if (isReauthError(failure)) {
        setReauthAction(() => () => removeMembership(companyId));
      } else {
        setError(failure);
      }
    } finally {
      setBusy(false);
    }
  }

  function addMembership(event) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const companyId = Number(form.get("companyId"));
    const role = String(form.get("role") || "viewer");
    if (!companyId) return;
    saveMembership(companyId, role, "Vínculo adicionado.");
  }

  return (
    <>
      <Modal
        title={`Vínculos de ${user.name}`}
        onClose={onClose}
        busy={busy}
      >
        <div className="form-stack">
          <ErrorBox error={error} />
          {loading ? (
            <Loading label="Carregando vínculos…" />
          ) : memberships.length ? (
            <div className="membership-list">
              {memberships.map(({ company, role }) => (
                <div key={company.id} className="membership-row">
                  <div className="membership-info">
                    <strong>{company.name}</strong>
                    <span>{company.active ? "Ativa" : "Inativa"} · {companyRoleLabel(role)}</span>
                  </div>
                  <div className="row-actions">
                    <select
                      aria-label={`Perfil em ${company.name}`}
                      value={role}
                      disabled={busy}
                      onChange={(event) =>
                        saveMembership(company.id, event.target.value, "Vínculo atualizado.")
                      }
                    >
                      <option value="viewer">Leitor</option>
                      <option value="operator">Operador</option>
                    </select>
                    <button
                      type="button"
                      className="button button-danger"
                      disabled={busy}
                      onClick={() => removeMembership(company.id)}
                    >
                      Revogar
                    </button>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <Empty title="Sem vínculos com empresas" icon={Building2}>
              Adicione um vínculo abaixo para conceder acesso a uma empresa.
            </Empty>
          )}

          {availableCompanies.length ? (
            <form onSubmit={addMembership} className="form-stack membership-add">
              <div className="form-grid-two">
                <div className="field-block">
                  <label htmlFor={`${formId}-add-company`}>Adicionar empresa</label>
                  <select id={`${formId}-add-company`} name="companyId" required defaultValue={String(availableCompanies[0].id)} disabled={busy}>
                    {availableCompanies.map((company) => (
                      <option key={company.id} value={company.id}>
                        {company.name}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="field-block">
                  <label htmlFor={`${formId}-add-role`}>Perfil inicial</label>
                  <select id={`${formId}-add-role`} name="role" defaultValue="viewer" disabled={busy}>
                    <option value="viewer">Leitor</option>
                    <option value="operator">Operador</option>
                  </select>
                </div>
              </div>
              <div className="modal-actions">
                <button type="button" className="button button-secondary" onClick={onClose} disabled={busy}>
                  Fechar
                </button>
                <button className="button button-success" disabled={busy}>
                  Adicionar vínculo
                </button>
              </div>
            </form>
          ) : (
            <div className="modal-actions">
              <button type="button" className="button button-secondary" onClick={onClose} disabled={busy}>
                Fechar
              </button>
            </div>
          )}
        </div>
      </Modal>
      {reauthAction ? (
        <ReauthModal
          currentUser={currentUser}
          onClose={() => setReauthAction(null)}
          onReauthenticated={() => {
            const retry = reauthAction;
            setReauthAction(null);
            retry();
          }}
        />
      ) : null}
    </>
  );
}

export default function Users({ currentUser, revision, onChanged, notify }) {
  const resource = useResource("/users", revision);
  const companiesResource = useResource("/companies", revision);
  const [editor, setEditor] = useState(null);
  const [managingMemberships, setManagingMemberships] = useState(null);
  const [deleting, setDeleting] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [issued, setIssued] = useState(null);
  const [reauthAction, setReauthAction] = useState(null);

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
      if (isReauthError(failure)) {
        setReauthAction(() => () => action(user, kind));
      } else {
        setError(failure);
      }
    }
  }

  const users = resource.data?.items ?? [];
  const companies = companiesResource.data?.items ?? [];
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
      if (isReauthError(failure)) {
        setBusy(false);
        setReauthAction(() => () => remove());
        return;
      }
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
                          className={`badge ${
                            user.role === "admin"
                              ? "badge-blue"
                              : user.role === "company_member"
                                ? "badge-green"
                                : "badge-neutral"
                          }`}
                        >
                          <span className="role-full">
                            {roleLabel(user.role)}
                          </span>
                          <span className="role-short">
                            {user.role === "admin"
                              ? "Admin"
                              : user.role === "company_member"
                                ? "Empresa"
                                : "Leitura"}
                          </span>
                        </span>
                      </td>
                      <td className="date-cell secondary-column">
                        {dateTime(user.createdAt)}
                      </td>
                      <td className="align-right">
                        <div className="row-actions">
                          {user.role === "company_member" ? (
                            <button
                              className="button button-secondary"
                              onClick={() => setManagingMemberships(user)}
                            >
                              Vínculos
                            </button>
                          ) : null}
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
          currentUser={currentUser}
          companies={companies}
          lastAdmin={lastAdmin}
          onClose={() => setEditor(null)}
          onSaved={(message) => {
            setEditor(null);
            onChanged();
            notify(message);
          }}
        />
      ) : null}
      {managingMemberships ? (
        <MembershipsModal
          user={managingMemberships}
          currentUser={currentUser}
          companies={companies}
          onClose={() => setManagingMemberships(null)}
          onChanged={onChanged}
          notify={notify}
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
      {reauthAction ? (
        <ReauthModal
          currentUser={currentUser}
          onClose={() => setReauthAction(null)}
          onReauthenticated={() => {
            const retry = reauthAction;
            setReauthAction(null);
            retry();
          }}
        />
      ) : null}
    </>
  );
}
