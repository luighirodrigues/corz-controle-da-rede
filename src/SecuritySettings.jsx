import { useState } from "react";
import { api, dateTime } from "./api";
import { Modal, ErrorBox } from "./components";
export default function SecuritySettings({
  onClose,
  onLoggedOut,
  currentUser,
  onAuthenticated,
}) {
  const [error, setError] = useState(null),
    [message, setMessage] = useState(""),
    [busy, setBusy] = useState(false),
    [codes, setCodes] = useState(null),
    [sessions, setSessions] = useState(null),
    [enrollment, setEnrollment] = useState(null),
    [confirmDisable, setConfirmDisable] = useState(false);
  async function loadSessions() {
    setError(null);
    try {
      setSessions((await api("/auth/sessions")).items);
    } catch (failure) {
      setError(failure);
    }
  }
  async function submit(event, path) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const body = Object.fromEntries(new FormData(event.currentTarget)),
        result = await api(path, {
          method: "POST",
          body: {
            ...body,
            ...(path === "/auth/mfa/confirm"
              ? { challengeToken: enrollment.challengeToken }
              : {}),
          },
        });
      if (path === "/auth/mfa/enable") {
        setEnrollment(result);
        setMessage("");
        return;
      }
      if (path === "/auth/mfa/cancel") {
        setEnrollment(null);
        setMessage("Ativação cancelada.");
        return;
      }
      if (result.user) {
        onAuthenticated(result);
        setEnrollment(null);
        setMessage("MFA ativado. Guarde seus códigos de recuperação.");
      }
      if (result.recoveryCodes) setCodes(result.recoveryCodes);
      if (
        [
          "/auth/change-password",
          "/auth/logout-all",
          "/auth/mfa/disable",
        ].includes(path)
      ) {
        onLoggedOut();
        return;
      }
      if (!result.user)
        setMessage(
          path === "/auth/reauth"
            ? "Reautenticação confirmada por 5 minutos."
            : "Novos códigos gerados. Guarde-os antes de fechar.",
        );
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  }
  return (
    <Modal title="Segurança da conta" onClose={onClose} busy={busy}>
      <div className="form-stack">
        <p>
          MFA {currentUser?.mfaEnabled ? "ativado" : "desativado"}.{" "}
          {currentUser?.mfaEnabled
            ? "Use senha e um novo código do autenticador para autorizar mudanças sensíveis."
            : "Sua senha autoriza mudanças sensíveis. Ative MFA para adicionar uma segunda etapa ao login."}{" "}
          Sessões expiram em 8 horas ou 30 minutos sem interação.
        </p>
        {!currentUser?.mfaEnabled ? (
          enrollment ? (
            <div className="form-stack">
              <p>
                Adicione esta chave ao aplicativo autenticador e confirme o
                código para ativar MFA.
              </p>
              <code style={{ overflowWrap: "anywhere" }}>
                {enrollment.secret}
              </code>
              <form
                className="form-stack"
                onSubmit={(e) => submit(e, "/auth/mfa/confirm")}
              >
                <label>
                  Código de ativação
                  <input
                    name="code"
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    pattern="[0-9]{6}"
                    maxLength={6}
                    required
                  />
                </label>
                <button className="button button-primary" disabled={busy}>
                  Confirmar ativação
                </button>
              </form>
              <form onSubmit={(e) => submit(e, "/auth/mfa/cancel")}>
                <button className="button button-secondary" disabled={busy}>
                  Cancelar ativação
                </button>
              </form>
            </div>
          ) : (
            <form
              className="form-stack"
              onSubmit={(e) => submit(e, "/auth/mfa/enable")}
            >
              <label>
                Senha para ativar MFA
                <input
                  name="password"
                  type="password"
                  autoComplete="current-password"
                  required
                  maxLength={128}
                />
              </label>
              <button className="button button-success" disabled={busy}>
                Ativar MFA
              </button>
            </form>
          )
        ) : confirmDisable ? (
          <form
            className="form-stack"
            onSubmit={(e) => submit(e, "/auth/mfa/disable")}
          >
            <p>
              Desativar MFA remove a segunda etapa e encerra todas as sessões.
              Confirme sua identidade para continuar.
            </p>
            <label>
              Senha para desativar MFA
              <input
                name="password"
                type="password"
                autoComplete="current-password"
                maxLength={128}
                required
              />
            </label>
            <label>
              Código para desativar MFA
              <input
                name="code"
                inputMode="numeric"
                autoComplete="one-time-code"
                pattern="[0-9]{6}"
                required
              />
            </label>
            <button className="button button-danger" disabled={busy}>
              Confirmar desativação
            </button>
            <button
              type="button"
              className="button button-secondary"
              onClick={() => setConfirmDisable(false)}
            >
              Cancelar desativação
            </button>
          </form>
        ) : (
          <button
            className="button button-danger"
            onClick={() => setConfirmDisable(true)}
          >
            Desativar MFA
          </button>
        )}
        <form
          className="form-stack"
          onSubmit={(e) => submit(e, "/auth/reauth")}
        >
          <label>
            Senha atual
            <input
              name="password"
              type="password"
              autoComplete="current-password"
              required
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
                required
              />
            </label>
          ) : null}
          <button className="button button-primary" disabled={busy}>
            Reautenticar
          </button>
        </form>
        {message ? <p role="status">{message}</p> : null}
        <form
          className="form-stack"
          onSubmit={(e) => submit(e, "/auth/change-password")}
        >
          <label>
            Nova senha
            <input
              name="password"
              type="password"
              autoComplete="new-password"
              minLength={15}
              maxLength={128}
              required
            />
          </label>
          <button className="button button-secondary" disabled={busy}>
            Alterar senha e encerrar sessões
          </button>
        </form>
        {currentUser?.mfaEnabled ? (
          <form onSubmit={(e) => submit(e, "/auth/recovery-codes")}>
            <button className="button button-secondary" disabled={busy}>
              Gerar novos códigos de recuperação
            </button>
          </form>
        ) : null}
        {codes ? (
          <>
            <p>Guarde agora. Os anteriores foram invalidados.</p>
            <pre style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
              {codes.join("\n")}
            </pre>
          </>
        ) : null}
        <form onSubmit={(e) => submit(e, "/auth/logout-all")}>
          <button className="button button-danger" disabled={busy}>
            Encerrar todas as sessões
          </button>
        </form>
        {currentUser?.mfaEnabled ? (
          <p>
            Para trocar o aplicativo autenticador, saia e use senha + código de
            recuperação; o fator anterior é invalidado imediatamente.
          </p>
        ) : null}
        <ErrorBox error={error} />
        {currentUser?.role === "admin" ? (
          <>
            <button className="button button-secondary" onClick={loadSessions}>
              Consultar sessões da rede
            </button>
            {sessions ? (
              <div className="table-scroll">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Conta</th>
                      <th>Última interação</th>
                      <th>Expira</th>
                    </tr>
                  </thead>
                  <tbody>
                    {sessions.map((session, index) => (
                      <tr key={index}>
                        <td>#{session.user_id}</td>
                        <td>{dateTime(session.activity_at)}</td>
                        <td>{dateTime(session.expires_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : null}
            <p>
              Para revogar sessões de outra conta, use Revogar na tela Usuários
              após reautenticar.
            </p>
          </>
        ) : null}
      </div>
    </Modal>
  );
}
