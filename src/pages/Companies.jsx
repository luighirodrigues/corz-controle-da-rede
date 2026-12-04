import { useState } from 'react';
import { Building2, LoaderCircle, Pencil, Plus, Power } from 'lucide-react';
import { api, isReauthError } from '../api';
import { useResource } from '../hooks';
import { Empty, ErrorBox, Loading, Modal } from '../components';

export function ReauthModal({ currentUser, onClose, onReauthenticated }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);

  async function submit(event) {
    event.preventDefault();
    const form = Object.fromEntries(new FormData(event.currentTarget));
    setBusy(true);
    setError(null);
    try {
      await api('/auth/reauth', { method: 'POST', body: form });
      onReauthenticated();
    } catch (failure) {
      setError(failure);
      setBusy(false);
    }
  }

  return (
    <Modal title="Reautenticação necessária" onClose={onClose} busy={busy}>
      <form onSubmit={submit} className="form-stack">
        <p className="modal-description">
          Confirme sua senha atual
          {currentUser?.mfaEnabled ? ' e o código do autenticador' : ''} para continuar esta operação.
        </p>
        <label>
          Senha atual
          <input
            name="password"
            type="password"
            autoComplete="current-password"
            required
            autoFocus
            disabled={busy}
          />
        </label>
        {currentUser?.mfaEnabled ? (
          <label>
            Código do autenticador
            <input
              name="code"
              inputMode="numeric"
              autoComplete="one-time-code"
              pattern="[0-9]{6}"
              maxLength={6}
              required
              disabled={busy}
            />
          </label>
        ) : null}
        <ErrorBox error={error} />
        <div className="modal-actions">
          <button type="button" className="button button-secondary" onClick={onClose} disabled={busy}>
            Cancelar
          </button>
          <button className="button button-primary" disabled={busy}>
            {busy ? (
              <>
                <LoaderCircle className="spin" size={16} />
                Confirmando…
              </>
            ) : (
              'Confirmar identidade'
            )}
          </button>
        </div>
      </form>
    </Modal>
  );
}

function CompanyForm({ company, currentUser, onClose, onSaved }) {
  const [name, setName] = useState(company?.name ?? '');
  const [active, setActive] = useState(company ? Boolean(company.active) : true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [reauthPayload, setReauthPayload] = useState(null);

  async function send(payload) {
    setBusy(true);
    setError(null);
    try {
      await api(company ? `/companies/${company.id}` : '/companies', {
        method: company ? 'PATCH' : 'POST',
        body: payload,
      });
      onSaved(company ? 'Empresa atualizada.' : 'Empresa cadastrada.');
    } catch (failure) {
      if (isReauthError(failure)) {
        setReauthPayload(payload);
        setBusy(false);
        return;
      }
      setError(failure);
      setBusy(false);
    }
  }

  function submit(event) {
    event.preventDefault();
    const trimmed = name.trim();
    if (!trimmed) return;
    send({ name: trimmed, active });
  }

  return (
    <>
      <Modal title={company ? 'Editar empresa' : 'Nova empresa'} onClose={onClose} busy={busy}>
        <form onSubmit={submit} className="form-stack">
          <label>
            Nome
            <input
              name="name"
              value={name}
              onChange={(event) => setName(event.target.value)}
              required
              minLength={2}
              maxLength={120}
              autoComplete="off"
              placeholder="Nome da empresa"
              disabled={busy}
            />
          </label>
          <label className="checkbox-field">
            <input
              name="active"
              type="checkbox"
              checked={active}
              onChange={(event) => setActive(event.target.checked)}
              disabled={busy}
            />
            <span>Empresa ativa</span>
          </label>
          <ErrorBox error={error} />
          <div className="modal-actions">
            <button type="button" className="button button-secondary" onClick={onClose} disabled={busy}>
              Cancelar
            </button>
            <button className="button button-success" disabled={busy}>
              {busy ? (
                <>
                  <LoaderCircle className="spin" size={16} />
                  Salvando…
                </>
              ) : (
                'Salvar'
              )}
            </button>
          </div>
        </form>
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

export default function Companies({ currentUser, revision, onChanged, notify }) {
  const resource = useResource('/companies', revision);
  const [editor, setEditor] = useState(null);
  const [togglingId, setTogglingId] = useState(null);
  const [error, setError] = useState(null);
  const [reauthAction, setReauthAction] = useState(null);

  const companies = resource.data?.items ?? [];

  async function toggleActive(company) {
    const payload = { name: company.name, active: !company.active };
    setTogglingId(company.id);
    setError(null);
    try {
      await api(`/companies/${company.id}`, { method: 'PATCH', body: payload });
      onChanged();
      notify(payload.active ? 'Empresa ativada.' : 'Empresa desativada.');
    } catch (failure) {
      if (isReauthError(failure)) {
        setReauthAction(() => () => toggleActive(company));
      } else {
        setError(failure);
      }
    } finally {
      setTogglingId(null);
    }
  }

  return (
    <>
      <section className="panel">
        <div className="list-toolbar">
          <span className="count-label">
            {companies.length} {companies.length === 1 ? 'empresa' : 'empresas'}
          </span>
          <button className="button button-success" onClick={() => setEditor({})}>
            <Plus size={17} />
            Nova empresa
          </button>
        </div>
        <ErrorBox error={resource.error} onRetry={resource.retry} />
        <ErrorBox error={error} />
        {!resource.data && resource.loading ? (
          <Loading />
        ) : resource.data ? (
          companies.length ? (
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Empresa</th>
                    <th>Estado</th>
                    <th className="align-right">Ações</th>
                  </tr>
                </thead>
                <tbody>
                  {companies.map((company) => (
                    <tr key={company.id}>
                      <td>
                        <strong>{company.name}</strong>
                      </td>
                      <td>
                        <span className={`badge ${company.active ? 'badge-green' : 'badge-neutral'}`}>
                          {company.active ? 'Ativa' : 'Inativa'}
                        </span>
                      </td>
                      <td className="align-right">
                        <div className="row-actions">
                          <button
                            className="button button-secondary"
                            disabled={togglingId === company.id}
                            onClick={() => toggleActive(company)}
                          >
                            <Power size={15} />
                            {company.active ? 'Desativar' : 'Ativar'}
                          </button>
                          <button
                            className="icon-button"
                            aria-label={`Editar ${company.name}`}
                            onClick={() => setEditor(company)}
                          >
                            <Pencil size={16} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <Empty title="Nenhuma empresa cadastrada" icon={Building2}>
              Cadastre uma empresa para gerenciar equipamentos e operadores.
            </Empty>
          )
        ) : null}
      </section>
      {editor ? (
        <CompanyForm
          company={editor.id ? editor : null}
          currentUser={currentUser}
          onClose={() => setEditor(null)}
          onSaved={(message) => {
            setEditor(null);
            onChanged();
            notify(message);
          }}
        />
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
