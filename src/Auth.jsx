import { useState } from "react";
import { ArrowRight, Eye, EyeOff, LoaderCircle } from "lucide-react";
import { api } from "./api";
import { ErrorBox, Logo } from "./components";
import ThemeToggle from "./ThemeToggle";

export default function Auth({ setup, onAuthenticated }) {
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const [visible, setVisible] = useState(false);
  const [flow, setFlow] = useState("login");
  const [notice, setNotice] = useState("");
  const [challenge, setChallenge] = useState(null);
  const [codes, setCodes] = useState(null);
  const [completed, setCompleted] = useState(null);
  const [username, setUsername] = useState("");
  const tokenFlow = ["activate", "reset"].includes(flow);
  const intro = {
    activate: "Cole o convite que você recebeu e defina sua senha.",
    reset: "Cole o token enviado pelo administrador e defina uma nova senha.",
    recover:
      "Sem acesso ao autenticador? Use um dos códigos de recuperação. Cada código funciona uma vez.",
  }[flow];
  function go(next) {
    setFlow(next);
    setChallenge(null);
    setError(null);
    setNotice("");
  }
  async function submit(event) {
    event.preventDefault();
    const form = Object.fromEntries(new FormData(event.currentTarget));
    if (form.username) setUsername(form.username);
    setBusy(true);
    setError(null);
    try {
      const path = challenge
        ? challenge.secret
          ? "/auth/enroll"
          : "/auth/verify"
        : flow === "activate"
          ? "/auth/activate"
          : flow === "reset"
            ? "/auth/reset"
            : flow === "recover"
              ? "/auth/recover"
              : setup
                ? "/setup"
                : "/login";
      const session = await api(path, {
        method: "POST",
        body: {
          ...form,
          ...(challenge ? { challengeToken: challenge.challengeToken } : {}),
        },
      });
      if (session.challengeToken) {
        setChallenge(session);
        return;
      }
      if (session.recoveryCodes) {
        setCodes(session.recoveryCodes);
        setCompleted(session);
        return;
      }
      if (session.user) onAuthenticated(session);
      else {
        if (flow === "reset")
          setNotice(
            "Senha redefinida. Entre com a nova senha; se MFA estiver ativado, use seu autenticador.",
          );
        setFlow("login");
        setChallenge(null);
      }
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  }
  return (
    <main className="auth-layout">
      <section className="auth-panel">
        <div className="auth-brand-row">
          <Logo />
          <ThemeToggle />
        </div>
        <div className="auth-form-wrap">
          <h1>
            {codes
              ? "Guarde seus códigos"
              : challenge
                ? "Verificação em duas etapas"
                : setup
                  ? "Criar administrador"
                  : ({
                      activate: "Ativar convite",
                      reset: "Redefinir senha",
                      recover: "Código de recuperação",
                    }[flow] ?? "Entrar")}
          </h1>
          {!codes && !challenge && !setup && intro ? (
            <p className="auth-intro">{intro}</p>
          ) : null}
          {codes ? (
            <>
              <p>
                Guarde estes códigos em lugar seguro. Cada código funciona uma
                vez; esta é a única exibição.
              </p>
              <pre style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
                {codes.join("\n")}
              </pre>
              <button
                className="button button-primary"
                onClick={() => onAuthenticated(completed)}
              >
                Guardei os códigos
              </button>
            </>
          ) : (
            <>
              <form onSubmit={submit} className="form-stack">
                {challenge ? (
                  <>
                    {challenge.secret ? (
                      <>
                        <p>
                          Adicione esta chave ao seu aplicativo autenticador e
                          confirme com o código de seis dígitos.
                        </p>
                        <code style={{ overflowWrap: "anywhere" }}>
                          {challenge.secret}
                        </code>
                      </>
                    ) : null}
                    <label>
                      Código do autenticador
                      <input
                        name="code"
                        inputMode="numeric"
                        autoComplete="one-time-code"
                        pattern="[0-9]{6}"
                        maxLength={6}
                        required
                        autoFocus
                      />
                    </label>
                  </>
                ) : (
                  <>
                    {setup ? (
                      <>
                        <label>
                          Token de instalação
                          <input
                            name="token"
                            type="password"
                            autoComplete="off"
                            required
                            placeholder="Token definido no servidor"
                          />
                        </label>
                        <label>
                          Seu nome
                          <input
                            name="name"
                            autoComplete="name"
                            required
                            maxLength={80}
                            placeholder="Como você quer ser chamado"
                          />
                        </label>
                      </>
                    ) : null}
                    {tokenFlow ? (
                      <label>
                        {flow === "activate" ? "Convite" : "Token recebido"}
                        <input
                          name="token"
                          type="password"
                          autoComplete="off"
                          required
                        />
                      </label>
                    ) : null}
                    {!tokenFlow ? (
                      <>
                        <label>
                          Usuário
                          <input
                            name="username"
                            defaultValue={username}
                            autoComplete="username"
                            required
                            minLength={3}
                            maxLength={40}
                            pattern="[a-zA-Z0-9._\-]+"
                            autoCapitalize="none"
                            spellCheck="false"
                            placeholder="Seu nome de usuário"
                          />
                        </label>
                      </>
                    ) : null}
                    <label>
                      Senha
                      <div className="password-field">
                        <input
                          name="password"
                          type={visible ? "text" : "password"}
                          autoComplete={
                            setup || tokenFlow
                              ? "new-password"
                              : "current-password"
                          }
                          required
                          minLength={setup || tokenFlow ? 15 : undefined}
                          maxLength={128}
                          placeholder={
                            setup || tokenFlow
                              ? "Pelo menos 15 caracteres"
                              : "Sua senha"
                          }
                        />
                        <button
                          type="button"
                          className="icon-button"
                          aria-label={
                            visible ? "Ocultar senha" : "Mostrar senha"
                          }
                          onClick={() => setVisible(!visible)}
                        >
                          {visible ? <EyeOff size={18} /> : <Eye size={18} />}
                        </button>
                      </div>
                    </label>
                    {flow === "recover" ? (
                      <label>
                        Código de recuperação
                        <input name="code" autoComplete="off" required />
                      </label>
                    ) : null}
                  </>
                )}
                {notice ? <p role="status">{notice}</p> : null}
                <ErrorBox error={error} />
                <button
                  className="button button-primary auth-submit"
                  disabled={busy}
                >
                  {busy ? (
                    <>
                      <LoaderCircle className="spin" size={17} />
                      Entrando…
                    </>
                  ) : (
                    <>
                      {setup && !challenge
                        ? "Criar conta"
                        : challenge
                          ? "Entrar"
                          : ({ activate: "Ativar conta", reset: "Redefinir senha" }[
                              flow
                            ] ?? "Entrar")}
                      <ArrowRight size={17} />
                    </>
                  )}
                </button>
              </form>
              {setup ? (
                <p className="auth-note">Use o token definido no servidor.</p>
              ) : (
                <nav className="auth-links" aria-label="Outras opções de acesso">
                  {challenge && !challenge.secret ? (
                    <button
                      type="button"
                      className="text-button"
                      onClick={() => go("recover")}
                    >
                      Usar código de recuperação
                    </button>
                  ) : null}
                  {challenge || flow !== "login" ? (
                    <button
                      type="button"
                      className="text-button"
                      onClick={() => go("login")}
                    >
                      Voltar para o login
                    </button>
                  ) : (
                    <>
                      <button
                        type="button"
                        className="text-button"
                        onClick={() => go("activate")}
                      >
                        Tenho um convite
                      </button>
                      <button
                        type="button"
                        className="text-button"
                        onClick={() => go("reset")}
                      >
                        Redefinir senha
                      </button>
                    </>
                  )}
                </nav>
              )}
            </>
          )}
        </div>
      </section>
    </main>
  );
}
