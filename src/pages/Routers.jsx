import { useEffect, useId, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  History,
  LoaderCircle,
  Pencil,
  Plus,
  Router as RouterIcon,
  ShieldAlert,
  Wifi,
} from 'lucide-react';
import {
  api,
  companyRoleLabel,
  connectionStatusMeta,
  dateTime,
  isReauthError,
  newIdempotencyKey,
  number,
  operationStatusMeta,
  operationTypeLabel,
} from '../api';
import { useResource } from '../hooks';
import { Empty, ErrorBox, Loading, Modal } from '../components';
import { ReauthModal } from './Companies';

const OPS_PAGE_SIZE = 10;

function parseListInput(text) {
  return String(text ?? '')
    .split(/[\n,]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function brandLabel(brand) {
  if (brand === 'huawei') return 'Huawei';
  if (brand === 'mikrotik') return 'MikroTik';
  return brand || '—';
}

function formatOperationParams(type, params) {
  if (!params || typeof params !== 'object') return '—';
  if (type === 'conntrack_clear') return 'Todas as conexões ativas';
  if (type === 'port_forward') {
    const proto = String(params.protocol || '').toUpperCase();
    const wan = params.wan ? ` · WAN ${params.wan}` : '';
    return `${params.externalPort}/${proto} → ${params.internalIp}:${params.internalPort}${wan}`;
  }
  if (type === 'dmz') {
    const wan = params.wan ? ` · WAN ${params.wan}` : '';
    return `IP ${params.internalIp}${wan}`;
  }
  return '—';
}

function operationEffectText(type, params) {
  if (type === 'conntrack_clear') {
    return 'Limpar a tabela de rastreamento de conexões (conntrack). Conexões ativas podem ser interrompidas imediatamente.';
  }
  if (type === 'port_forward') {
    const wan = params.wan ? ` pela WAN ${params.wan}` : '';
    return `Redirecionar a porta externa ${params.externalPort}/${String(params.protocol).toUpperCase()} para ${params.internalIp}:${params.internalPort}${wan}.`;
  }
  if (type === 'dmz') {
    const wan = params.wan ? ` pela WAN ${params.wan}` : '';
    return `Expor o endereço interno ${params.internalIp} em DMZ${wan}. Tráfego de entrada não tratado por regras anteriores será encaminhado a este host.`;
  }
  return '';
}

function safeResultSummary(result) {
  if (!result) return '';
  if (typeof result === 'string') return result;
  return result.summary || result.message || result.error || '';
}

function RouterFormModal({ company, router, currentUser, onClose, onSaved }) {
  const formId = useId();
  const [name, setName] = useState(router?.name ?? '');
  const [brand, setBrand] = useState(router?.brand ?? 'huawei');
  const [model, setModel] = useState(router?.model ?? 'AR280');
  const [managementHost, setManagementHost] = useState(router?.managementHost ?? '');
  const [managementPort, setManagementPort] = useState(String(router?.managementPort ?? 22));
  const [transport, setTransport] = useState(router?.transport ?? 'ssh');
  const [username, setUsername] = useState(router?.username ?? '');
  const [password, setPassword] = useState('');
  const [sshHostFingerprint, setSshHostFingerprint] = useState('');
  const [httpsTrustProfile, setHttpsTrustProfile] = useState('');
  const [lanNetworksText, setLanNetworksText] = useState((router?.lanNetworks ?? []).join(', '));
  const [wanTargetsText, setWanTargetsText] = useState((router?.wanTargets ?? []).join(', '));
  const [active, setActive] = useState(router ? Boolean(router.active) : true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [reauthPayload, setReauthPayload] = useState(null);

  function handleBrandChange(nextBrand) {
    setBrand(nextBrand);
    if (nextBrand === 'huawei' && (!model || model === 'RB750Gr3')) setModel('AR280');
    if (nextBrand === 'mikrotik' && model === 'AR280') setModel('');
  }

  function handleTransportChange(nextTransport) {
    setTransport(nextTransport);
    if (nextTransport === 'https' && managementPort === '22') setManagementPort('443');
    if (nextTransport === 'ssh' && managementPort === '443') setManagementPort('22');
  }

  async function send(payload) {
    setBusy(true);
    setError(null);
    try {
      const saved = await api(
        router
          ? `/companies/${company.id}/routers/${router.id}`
          : `/companies/${company.id}/routers`,
        {
          method: router ? 'PATCH' : 'POST',
          body: payload,
        },
      );
      setPassword('');
      setSshHostFingerprint('');
      setHttpsTrustProfile('');
      onSaved(saved, router ? 'Equipamento atualizado.' : 'Equipamento cadastrado.');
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
    const payload = {
      name: name.trim(),
      brand,
      model: model.trim(),
      managementHost: managementHost.trim(),
      managementPort: Number(managementPort),
      transport,
      username: username.trim(),
      active,
      lanNetworks: parseListInput(lanNetworksText),
      wanTargets: parseListInput(wanTargetsText),
    };
    if (password) payload.password = password;
    if (transport === 'ssh' && sshHostFingerprint.trim()) {
      payload.sshHostFingerprint = sshHostFingerprint.trim();
    }
    if (transport === 'https' && httpsTrustProfile.trim()) {
      payload.httpsTrustProfile = httpsTrustProfile.trim();
    }
    send(payload);
  }

  return (
    <>
      <Modal
        title={router ? `Editar ${router.name}` : 'Novo equipamento'}
        onClose={onClose}
        busy={busy}
      >
        <form onSubmit={submit} className="form-stack">
          <label>
            Nome
            <input
              name="name"
              value={name}
              onChange={(event) => setName(event.target.value)}
              required
              minLength={2}
              maxLength={100}
              autoComplete="off"
              placeholder="Ex.: AR280 Matriz"
              disabled={busy}
            />
          </label>
          <div className="form-grid-two">
            <div className="field-block">
              <label htmlFor={`${formId}-brand`}>Marca</label>
              <select
                id={`${formId}-brand`}
                name="brand"
                value={brand}
                onChange={(event) => handleBrandChange(event.target.value)}
                disabled={busy}
              >
                <option value="huawei">Huawei</option>
                <option value="mikrotik">MikroTik</option>
              </select>
            </div>
            <label>
              Modelo
              <input
                name="model"
                value={model}
                onChange={(event) => setModel(event.target.value)}
                required
                minLength={2}
                maxLength={64}
                autoComplete="off"
                placeholder={brand === 'huawei' ? 'AR280' : 'Ex.: RB750Gr3'}
                disabled={busy}
              />
            </label>
          </div>
          <div className="form-grid-two">
            <label>
              Host de gerenciamento
              <input
                name="managementHost"
                value={managementHost}
                onChange={(event) => setManagementHost(event.target.value)}
                required
                maxLength={255}
                autoComplete="off"
                placeholder="10.10.0.1"
                disabled={busy}
              />
            </label>
            <label>
              Porta
              <input
                name="managementPort"
                type="number"
                min={1}
                max={65535}
                value={managementPort}
                onChange={(event) => setManagementPort(event.target.value)}
                required
                disabled={busy}
              />
            </label>
          </div>
          <div className="form-grid-two">
            <div className="field-block">
              <label htmlFor={`${formId}-transport`}>Transporte</label>
              <select
                id={`${formId}-transport`}
                name="transport"
                value={transport}
                onChange={(event) => handleTransportChange(event.target.value)}
                disabled={busy}
              >
                <option value="ssh">SSH</option>
                <option value="https">HTTPS</option>
              </select>
            </div>
            <label>
              Usuário
              <input
                name="username"
                value={username}
                onChange={(event) => setUsername(event.target.value)}
                required
                maxLength={64}
                autoComplete="off"
                disabled={busy}
              />
            </label>
          </div>
          <label>
            Senha (somente gravação)
            <input
              name="password"
              type="password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              autoComplete="new-password"
              placeholder={
                router?.hasCredential
                  ? 'Credencial configurada; deixe em branco para manter'
                  : 'Informe a senha de gerenciamento'
              }
              disabled={busy}
            />
          </label>
          {transport === 'ssh' ? (
            <label>
              Impressão digital SSH (SHA256)
              <input
                name="sshHostFingerprint"
                value={sshHostFingerprint}
                onChange={(event) => setSshHostFingerprint(event.target.value)}
                autoComplete="off"
                placeholder={
                  router
                    ? 'Deixe em branco para manter a impressão digital atual'
                    : 'SHA256:...'
                }
                disabled={busy}
              />
            </label>
          ) : (
            <label>
              Perfil de confiança HTTPS
              <input
                name="httpsTrustProfile"
                value={httpsTrustProfile}
                onChange={(event) => setHttpsTrustProfile(event.target.value)}
                autoComplete="off"
                placeholder={
                  router
                    ? 'Deixe em branco para manter o perfil atual'
                    : 'Referência configurada no ambiente'
                }
                disabled={busy}
              />
            </label>
          )}
          <div className="field-block">
            <label htmlFor={`${formId}-lan`}>Redes LAN (CIDR)</label>
            <input
              id={`${formId}-lan`}
              name="lanNetworks"
              value={lanNetworksText}
              onChange={(event) => setLanNetworksText(event.target.value)}
              autoComplete="off"
              placeholder="192.168.10.0/24, 10.0.0.0/24"
              aria-describedby={`${formId}-lan-hint`}
              disabled={busy}
            />
            <span className="field-hint" id={`${formId}-lan-hint`}>Separe múltiplos CIDRs por vírgula.</span>
          </div>
          <div className="field-block">
            <label htmlFor={`${formId}-wan`}>Alvos WAN autorizados</label>
            <input
              id={`${formId}-wan`}
              name="wanTargets"
              value={wanTargetsText}
              onChange={(event) => setWanTargetsText(event.target.value)}
              autoComplete="off"
              placeholder="GE0/0/1, 203.0.113.10"
              aria-describedby={`${formId}-wan-hint`}
              disabled={busy}
            />
            <span className="field-hint" id={`${formId}-wan-hint`}>Interfaces ou IPs WAN separados por vírgula.</span>
          </div>
          <label className="checkbox-field">
            <input
              name="active"
              type="checkbox"
              checked={active}
              onChange={(event) => setActive(event.target.checked)}
              disabled={busy}
            />
            <span>Equipamento ativo</span>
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
                'Salvar equipamento'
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

function ResolveOperationModal({ company, router, operation, currentUser, onClose, onResolved }) {
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [reauthReason, setReauthReason] = useState(null);

  async function send(text) {
    setBusy(true);
    setError(null);
    try {
      const updated = await api(
        `/companies/${company.id}/routers/${router.id}/operations/${operation.id}/resolve`,
        {
          method: 'POST',
          body: { reason: text },
        },
      );
      onResolved(updated);
    } catch (failure) {
      if (isReauthError(failure)) {
        setReauthReason(text);
        setBusy(false);
        return;
      }
      setError(failure);
      setBusy(false);
    }
  }

  function submit(event) {
    event.preventDefault();
    const trimmed = reason.trim();
    if (!trimmed) return;
    send(trimmed);
  }

  return (
    <>
      <Modal title="Resolver pendência inconclusiva" onClose={onClose} busy={busy}>
        <form onSubmit={submit} className="form-stack">
          <p className="modal-description">
            Operação <strong>{operationTypeLabel(operation.type)}</strong> (
            {formatOperationParams(operation.type, operation.parameters)}) em{' '}
            <strong>{router.name}</strong>. O registro original permanece preservado no histórico.
          </p>
          <label>
            Justificativa
            <input
              name="reason"
              value={reason}
              onChange={(event) => setReason(event.target.value)}
              required
              minLength={3}
              maxLength={500}
              autoComplete="off"
              placeholder="Descreva a verificação realizada"
              disabled={busy}
            />
          </label>
          <ErrorBox error={error} />
          <div className="modal-actions">
            <button type="button" className="button button-secondary" onClick={onClose} disabled={busy}>
              Cancelar
            </button>
            <button className="button button-primary" disabled={busy}>
              {busy ? (
                <>
                  <LoaderCircle className="spin" size={16} />
                  Registrando…
                </>
              ) : (
                'Registrar resolução'
              )}
            </button>
          </div>
        </form>
      </Modal>
      {reauthReason !== null ? (
        <ReauthModal
          currentUser={currentUser}
          onClose={() => setReauthReason(null)}
          onReauthenticated={() => {
            const text = reauthReason;
            setReauthReason(null);
            send(text);
          }}
        />
      ) : null}
    </>
  );
}

function RouterWorkspace({
  company,
  router,
  currentUser,
  canOperate,
  isGlobalAdmin,
  revision,
  onRouterChanged,
  onEditRouter,
  notify,
}) {
  const formId = useId();
  const [opsPage, setOpsPage] = useState(0);
  const [opsRevision, setOpsRevision] = useState(0);
  const [testingConn, setTestingConn] = useState(false);
  const [connFeedback, setConnFeedback] = useState(null);
  const [connError, setConnError] = useState(null);

  const availableActions = Array.isArray(router.availableActions) ? router.availableActions : [];
  const [selectedAction, setSelectedAction] = useState(availableActions[0] ?? '');

  // Dedicated action form fields
  const [protocol, setProtocol] = useState('tcp');
  const [externalPort, setExternalPort] = useState('');
  const [internalIp, setInternalIp] = useState('');
  const [internalPort, setInternalPort] = useState('');
  const [dmzIp, setDmzIp] = useState('');
  const wanTargets = Array.isArray(router.wanTargets) ? router.wanTargets : [];
  const lanNetworks = Array.isArray(router.lanNetworks) ? router.lanNetworks : [];
  const [wan, setWan] = useState(wanTargets.length === 1 ? wanTargets[0] : '');

  // Frozen operation attempt & confirmation state
  const [frozenAttempt, setFrozenAttempt] = useState(null);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [opBusy, setOpBusy] = useState(false);
  const [opError, setOpError] = useState(null);
  const [lastOperation, setLastOperation] = useState(null);

  const [resolvingOp, setResolvingOp] = useState(null);
  const [reauthCallback, setReauthCallback] = useState(null);

  const mountedRef = useRef(true);
  const abortRef = useRef(null);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      abortRef.current?.abort();
    };
  }, []);

  useEffect(() => {
    if (wanTargets.length === 1) {
      setWan(wanTargets[0]);
    } else if (wan && !wanTargets.includes(wan)) {
      setWan('');
    }
  }, [router.wanTargets]);

  useEffect(() => {
    if (!availableActions.includes(selectedAction)) {
      setSelectedAction(availableActions[0] ?? '');
    }
  }, [router.availableActions]);

  const opsResource = useResource(
    `/companies/${company.id}/routers/${router.id}/operations?limit=${OPS_PAGE_SIZE}&offset=${opsPage * OPS_PAGE_SIZE}`,
    revision + opsRevision,
  );
  const opsData = opsResource.data;
  const opsItems = opsData?.items ?? [];
  const opsTotal = opsData?.total ?? 0;

  const hasBlockingPending = opsItems.some(
    (op) => op.status === 'running' || (op.status === 'inconclusive' && !op.resolution),
  );

  const connMeta = connectionStatusMeta(router.connectionStatus);
  const staleTest =
    router.connectionTestedVersion !== null &&
    router.connectionTestedVersion !== undefined &&
    router.connectionTestedVersion !== router.configVersion;

  async function runConnectionTest() {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setTestingConn(true);
    setConnError(null);
    setConnFeedback(null);
    try {
      const updated = await api(
        `/companies/${company.id}/routers/${router.id}/connection-test`,
        {
          method: 'POST',
          body: {},
          signal: controller.signal,
        },
      );
      if (!mountedRef.current || controller.signal.aborted) return;
      setConnFeedback(updated);
      onRouterChanged(updated);
      notify(`Teste de conexão: ${connectionStatusMeta(updated.connectionStatus).label}.`);
    } catch (failure) {
      if (failure.name === 'AbortError' || !mountedRef.current) return;
      if (isReauthError(failure)) {
        setReauthCallback(() => () => runConnectionTest());
      } else {
        setConnError(failure);
      }
    } finally {
      if (mountedRef.current) setTestingConn(false);
    }
  }

  function prepareAttempt(event) {
    event.preventDefault();
    if (frozenAttempt) return;
    let parameters = {};
    if (selectedAction === 'port_forward') {
      parameters = {
        protocol,
        externalPort: Number(externalPort),
        internalIp: internalIp.trim(),
        internalPort: Number(internalPort),
        ...(wan ? { wan } : {}),
      };
    } else if (selectedAction === 'dmz') {
      parameters = {
        internalIp: dmzIp.trim(),
        ...(wan ? { wan } : {}),
      };
    }
    setOpError(null);
    setFrozenAttempt({
      type: selectedAction,
      parameters,
      idempotencyKey: newIdempotencyKey(),
    });
    setConfirmOpen(true);
  }

  async function dispatchAttempt(attempt) {
    if (!attempt) return;
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setOpBusy(true);
    setOpError(null);
    try {
      const result = await api(
        `/companies/${company.id}/routers/${router.id}/operations`,
        {
          method: 'POST',
          body: attempt,
          signal: controller.signal,
        },
      );
      if (!mountedRef.current || controller.signal.aborted) return;
      setFrozenAttempt(null);
      setConfirmOpen(false);
      setLastOperation(result);
      setOpsPage(0);
      setOpsRevision((value) => value + 1);
      onRouterChanged();
      notify(`${operationTypeLabel(result.type)}: ${operationStatusMeta(result.status).label}.`);
    } catch (failure) {
      if (failure.name === 'AbortError' || !mountedRef.current) return;
      if (isReauthError(failure)) {
        setConfirmOpen(false);
        setOpBusy(false);
        setReauthCallback(() => () => dispatchAttempt(attempt));
        return;
      }
      setConfirmOpen(false);
      setOpError(failure);
    } finally {
      if (mountedRef.current) setOpBusy(false);
    }
  }

  function discardAttempt() {
    setFrozenAttempt(null);
    setConfirmOpen(false);
    setOpError(null);
  }

  const natReady = wanTargets.length > 0 && lanNetworks.length > 0;

  return (
    <div className="router-workspace">
      <section className="panel router-section">
        <div className="panel-heading">
          <div>
            <h2>
              <Wifi size={18} />
              Conexão do equipamento — {router.name}
            </h2>
            <p>
              {brandLabel(router.brand)} {router.model} · {router.managementHost}:{router.managementPort} (
              {String(router.transport || '').toUpperCase()}) · Config v{router.configVersion}
            </p>
          </div>
          <div className="row-actions">
            <span className={`badge badge-${connMeta.tone}`}>{connMeta.label}</span>
            {isGlobalAdmin ? (
              <button className="button button-secondary" onClick={() => onEditRouter(router)}>
                <Pencil size={15} />
                Editar cadastro
              </button>
            ) : null}
            {canOperate ? (
              <button
                className="button button-primary"
                disabled={!router.active || testingConn}
                onClick={runConnectionTest}
              >
                {testingConn ? (
                  <>
                    <LoaderCircle className="spin" size={16} />
                    Testando…
                  </>
                ) : (
                  <>
                    <Activity size={16} />
                    Testar conexão
                  </>
                )}
              </button>
            ) : null}
          </div>
        </div>

        <div className="router-facts">
          <div>
            <span className="muted">Estado</span>
            <strong>{router.active ? 'Ativo' : 'Inativo'}</strong>
          </div>
          <div>
            <span className="muted">Credencial</span>
            <strong>{router.hasCredential ? 'Configurada' : 'Não configurada'}</strong>
          </div>
          <div>
            <span className="muted">Firmware</span>
            <strong>{router.firmware || 'Não identificado'}</strong>
          </div>
          <div>
            <span className="muted">Modelo observado</span>
            <strong>{router.observedModel || 'Não identificado'}</strong>
            {router.observedModel &&
            router.model &&
            router.observedModel.trim().toLowerCase() !== router.model.trim().toLowerCase() ? (
              <span className="muted">Cadastrado: {router.model}</span>
            ) : null}
          </div>
          <div>
            <span className="muted">Identidade observada</span>
            <strong>{router.observedIdentity || 'Não identificada'}</strong>
          </div>
          <div>
            <span className="muted">Último teste</span>
            <strong>
              {router.connectionTestedAt
                ? `${dateTime(router.connectionTestedAt)} (v${router.connectionTestedVersion ?? '—'})`
                : 'Nunca testado'}
            </strong>
          </div>
          <div>
            <span className="muted">Redes LAN</span>
            <strong>{lanNetworks.length ? lanNetworks.join(', ') : 'Nenhuma configurada'}</strong>
          </div>
          <div>
            <span className="muted">Alvos WAN</span>
            <strong>{wanTargets.length ? wanTargets.join(', ') : 'Nenhum configurado'}</strong>
          </div>
        </div>

        {staleTest ? (
          <div className="alert alert-warning" role="status">
            <AlertTriangle size={18} />
            <div>
              Configuração alterada (v{router.configVersion}) após o último teste de conexão (v
              {router.connectionTestedVersion}). Execute um novo teste antes de operar.
            </div>
          </div>
        ) : null}
        {connFeedback ? (
          <div className="alert alert-info-inline" role="status">
            <CheckCircle2 size={18} />
            <div>
              Resultado da verificação de conexão:{' '}
              <strong>{connectionStatusMeta(connFeedback.connectionStatus).label}</strong>.
            </div>
          </div>
        ) : null}
        <ErrorBox error={connError} />
      </section>

      <section className="panel router-section">
        <div className="panel-heading">
          <div>
            <h2>Ações operacionais</h2>
            <p>
              Apenas ações publicadas para este equipamento e autorizadas para o seu perfil ficam
              disponíveis.
            </p>
          </div>
        </div>

        <div className="router-action-body">
          {hasBlockingPending ? (
            <div className="alert alert-warning" role="status">
              <ShieldAlert size={18} />
              <div>
                Há uma operação em execução ou com resultado inconclusivo pendente. Novas execuções
                ficam bloqueadas até a conclusão ou resolução por um administrador global.
              </div>
            </div>
          ) : null}

          {lastOperation ? (
            <div
              className={`alert ${
                lastOperation.status === 'confirmed'
                  ? 'alert-success-inline'
                  : lastOperation.status === 'failed'
                    ? 'alert-error'
                    : 'alert-warning'
              }`}
              role="status"
            >
              <CheckCircle2 size={18} />
              <div>
                <strong>
                  {operationTypeLabel(lastOperation.type)} —{' '}
                  {operationStatusMeta(lastOperation.status).label}
                </strong>
                {safeResultSummary(lastOperation.result) ? (
                  <span>{safeResultSummary(lastOperation.result)}</span>
                ) : null}
              </div>
            </div>
          ) : null}

          {frozenAttempt && opError && !confirmOpen ? (
            <div className="alert alert-error" role="alert">
              <AlertTriangle size={19} />
              <div>
                <strong>Falha no envio da operação: {opError.message}</strong>
                <span>
                  Os parâmetros e a chave desta tentativa foram preservados para reenvio seguro.
                </span>
                <div className="retry-actions">
                  <button
                    type="button"
                    className="button button-primary"
                    disabled={opBusy}
                    onClick={() => dispatchAttempt(frozenAttempt)}
                  >
                    {opBusy ? (
                      <>
                        <LoaderCircle className="spin" size={16} />
                        Reenviando…
                      </>
                    ) : (
                      'Reenviar mesma tentativa'
                    )}
                  </button>
                  <button
                    type="button"
                    className="button button-secondary"
                    disabled={opBusy}
                    onClick={discardAttempt}
                  >
                    Descartar tentativa
                  </button>
                </div>
              </div>
            </div>
          ) : null}

          {!canOperate ? (
            <p className="muted">
              Seu perfil nesta empresa é de leitor. Apenas operadores e administradores podem
              executar ações ou testar conexão.
            </p>
          ) : !router.active ? (
            <p className="muted">
              Equipamento inativo. Reative o cadastro para habilitar novas ações operacionais.
            </p>
          ) : availableActions.length === 0 ? (
            <p className="muted">
              Nenhuma ação operacional aprovada para este equipamento no momento.
            </p>
          ) : (
            <>
              {availableActions.length > 1 ? (
                <div className="action-tabs" role="tablist" aria-label="Ações disponíveis">
                  {availableActions.map((actionKey) => (
                    <button
                      key={actionKey}
                      type="button"
                      role="tab"
                      aria-selected={selectedAction === actionKey}
                      className={`button ${
                        selectedAction === actionKey ? 'button-primary' : 'button-secondary'
                      }`}
                      disabled={Boolean(frozenAttempt) || opBusy}
                      onClick={() => setSelectedAction(actionKey)}
                    >
                      {operationTypeLabel(actionKey)}
                    </button>
                  ))}
                </div>
              ) : null}

              <form onSubmit={prepareAttempt} className="form-stack action-form">
                {selectedAction === 'conntrack_clear' ? (
                  <>
                    <p className="muted">
                      Remove as entradas atuais de rastreamento de conexões (conntrack). Conexões
                      ativas podem ser interrompidas e restabelecidas em seguida.
                    </p>
                    <div className="action-submit-row">
                      <button
                        className="button button-danger"
                        disabled={Boolean(frozenAttempt) || opBusy}
                      >
                        Limpar conntrack
                      </button>
                    </div>
                  </>
                ) : null}

                {selectedAction === 'port_forward' ? (
                  <>
                    {!natReady ? (
                      <div className="alert alert-warning" role="status">
                        <AlertTriangle size={18} />
                        <div>
                          Configure redes LAN e alvos WAN autorizados no equipamento para liberar
                          redirecionamento de portas.
                        </div>
                      </div>
                    ) : null}
                    <div className="form-grid-two">
                      <div className="field-block">
                        <label htmlFor={`${formId}-protocol`}>Protocolo</label>
                        <select
                          id={`${formId}-protocol`}
                          name="protocol"
                          value={protocol}
                          onChange={(event) => setProtocol(event.target.value)}
                          disabled={Boolean(frozenAttempt) || opBusy}
                        >
                          <option value="tcp">TCP</option>
                          <option value="udp">UDP</option>
                        </select>
                      </div>
                      <label>
                        Porta externa
                        <input
                          name="externalPort"
                          type="number"
                          min={1}
                          max={65535}
                          value={externalPort}
                          onChange={(event) => setExternalPort(event.target.value)}
                          required
                          placeholder="8080"
                          disabled={Boolean(frozenAttempt) || opBusy}
                        />
                      </label>
                      <label>
                        IP interno
                        <input
                          name="internalIp"
                          value={internalIp}
                          onChange={(event) => setInternalIp(event.target.value)}
                          required
                          autoComplete="off"
                          placeholder="192.168.10.50"
                          disabled={Boolean(frozenAttempt) || opBusy}
                        />
                      </label>
                      <label>
                        Porta interna
                        <input
                          name="internalPort"
                          type="number"
                          min={1}
                          max={65535}
                          value={internalPort}
                          onChange={(event) => setInternalPort(event.target.value)}
                          required
                          placeholder="80"
                          disabled={Boolean(frozenAttempt) || opBusy}
                        />
                      </label>
                    </div>
                    {wanTargets.length > 0 ? (
                      <div className="field-block">
                        <label htmlFor={`${formId}-pf-wan`}>WAN</label>
                        <select
                          id={`${formId}-pf-wan`}
                          name="wan"
                          value={wan}
                          onChange={(event) => setWan(event.target.value)}
                          required={wanTargets.length > 1}
                          aria-describedby={wanTargets.length === 1 ? `${formId}-pf-wan-hint` : undefined}
                          disabled={Boolean(frozenAttempt) || opBusy}
                        >
                          {wanTargets.length > 1 ? (
                            <option value="">Selecione a WAN</option>
                          ) : null}
                          {wanTargets.map((target) => (
                            <option key={target} value={target}>
                              {target}
                            </option>
                          ))}
                        </select>
                        {wanTargets.length === 1 ? (
                          <span className="field-hint" id={`${formId}-pf-wan-hint`}>
                            WAN inferida automaticamente.
                          </span>
                        ) : null}
                      </div>
                    ) : null}
                    <div className="action-submit-row">
                      <button
                        className="button button-primary"
                        disabled={Boolean(frozenAttempt) || opBusy || !natReady}
                      >
                        Aplicar redirecionamento
                      </button>
                    </div>
                  </>
                ) : null}

                {selectedAction === 'dmz' ? (
                  <>
                    {!natReady ? (
                      <div className="alert alert-warning" role="status">
                        <AlertTriangle size={18} />
                        <div>
                          Configure redes LAN e alvos WAN autorizados no equipamento para liberar
                          configuração de DMZ.
                        </div>
                      </div>
                    ) : null}
                    <label>
                      IP interno de destino
                      <input
                        name="dmzIp"
                        value={dmzIp}
                        onChange={(event) => setDmzIp(event.target.value)}
                        required
                        autoComplete="off"
                        placeholder="192.168.10.100"
                        disabled={Boolean(frozenAttempt) || opBusy}
                      />
                    </label>
                    {wanTargets.length > 0 ? (
                      <div className="field-block">
                        <label htmlFor={`${formId}-dmz-wan`}>WAN</label>
                        <select
                          id={`${formId}-dmz-wan`}
                          name="wan"
                          value={wan}
                          onChange={(event) => setWan(event.target.value)}
                          required={wanTargets.length > 1}
                          aria-describedby={wanTargets.length === 1 ? `${formId}-dmz-wan-hint` : undefined}
                          disabled={Boolean(frozenAttempt) || opBusy}
                        >
                          {wanTargets.length > 1 ? (
                            <option value="">Selecione a WAN</option>
                          ) : null}
                          {wanTargets.map((target) => (
                            <option key={target} value={target}>
                              {target}
                            </option>
                          ))}
                        </select>
                        {wanTargets.length === 1 ? (
                          <span className="field-hint" id={`${formId}-dmz-wan-hint`}>
                            WAN inferida automaticamente.
                          </span>
                        ) : null}
                      </div>
                    ) : null}
                    <div className="action-submit-row">
                      <button
                        className="button button-danger"
                        disabled={Boolean(frozenAttempt) || opBusy || !natReady}
                      >
                        Configurar DMZ
                      </button>
                    </div>
                  </>
                ) : null}
              </form>
            </>
          )}
        </div>
      </section>

      <section className="panel router-section">
        <div className="panel-heading">
          <div>
            <h2>
              <History size={18} />
              Histórico de operações
            </h2>
            <p>
              Estado da execução (confirmada, em execução, falhou ou inconclusiva) separado do
              diagnóstico de conexão.
            </p>
          </div>
        </div>
        <ErrorBox error={opsResource.error} onRetry={opsResource.retry} />
        {!opsData && opsResource.loading ? (
          <Loading />
        ) : opsData ? (
          opsItems.length ? (
            <>
              <div className="table-scroll">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Data</th>
                      <th>Ação</th>
                      <th>Parâmetros</th>
                      <th>Config</th>
                      <th>Resultado</th>
                      {isGlobalAdmin ? <th className="align-right">Resolução</th> : null}
                    </tr>
                  </thead>
                  <tbody>
                    {opsItems.map((op) => {
                      const statusMeta = operationStatusMeta(op.status);
                      const summary = safeResultSummary(op.result);
                      return (
                        <tr key={op.id}>
                          <td className="date-cell">{dateTime(op.createdAt)}</td>
                          <td>{operationTypeLabel(op.type)}</td>
                          <td>{formatOperationParams(op.type, op.parameters)}</td>
                          <td className="numeric">v{op.configVersion}</td>
                          <td>
                            <span className={`badge badge-${statusMeta.tone}`}>
                              {statusMeta.label}
                            </span>
                            {summary ? <span className="audit-detail">{summary}</span> : null}
                            {op.resolution ? (
                              <span className="audit-detail">
                                Resolvida ({dateTime(op.resolution.resolvedAt || op.resolution.at)}):{' '}
                                {op.resolution.reason}
                              </span>
                            ) : null}
                          </td>
                          {isGlobalAdmin ? (
                            <td className="align-right">
                              {op.status === 'inconclusive' && !op.resolution ? (
                                <button
                                  className="button button-secondary"
                                  onClick={() => setResolvingOp(op)}
                                >
                                  Resolver
                                </button>
                              ) : (
                                <span className="muted">—</span>
                              )}
                            </td>
                          ) : null}
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
              <div className="pagination">
                <span>
                  {opsTotal
                    ? `${number(opsPage * OPS_PAGE_SIZE + 1)}–${number(
                        Math.min((opsPage + 1) * OPS_PAGE_SIZE, opsTotal),
                      )} de ${number(opsTotal)} operações`
                    : '0 operações'}
                </span>
                <div>
                  <button
                    className="icon-button"
                    aria-label="Página anterior"
                    disabled={opsPage <= 0}
                    onClick={() => setOpsPage((p) => Math.max(0, p - 1))}
                  >
                    <ArrowLeft size={17} />
                  </button>
                  <span>
                    Página {opsPage + 1} de {Math.max(1, Math.ceil(opsTotal / OPS_PAGE_SIZE))}
                  </span>
                  <button
                    className="icon-button"
                    aria-label="Próxima página"
                    disabled={(opsPage + 1) * OPS_PAGE_SIZE >= opsTotal}
                    onClick={() => setOpsPage((p) => p + 1)}
                  >
                    <ArrowRight size={17} />
                  </button>
                </div>
              </div>
            </>
          ) : (
            <Empty title="Nenhuma operação registrada" icon={History}>
              As execuções realizadas neste equipamento aparecerão aqui.
            </Empty>
          )
        ) : null}
      </section>

      {confirmOpen && frozenAttempt ? (
        <Modal title="Confirmar operação" onClose={discardAttempt} busy={opBusy}>
          <div className="form-stack">
            <p className="modal-description">
              <strong>Empresa:</strong> {company.name}
            </p>
            <p className="modal-description">
              <strong>Equipamento:</strong> {router.name} ({router.managementHost})
            </p>
            <p className="modal-description">
              <strong>Efeito solicitado:</strong>{' '}
              {operationEffectText(frozenAttempt.type, frozenAttempt.parameters)}
            </p>
            <ErrorBox error={opError} />
            <div className="modal-actions">
              <button
                type="button"
                className="button button-secondary"
                onClick={discardAttempt}
                disabled={opBusy}
              >
                Cancelar
              </button>
              <button
                type="button"
                className="button button-danger"
                onClick={() => dispatchAttempt(frozenAttempt)}
                disabled={opBusy}
              >
                {opBusy ? (
                  <>
                    <LoaderCircle className="spin" size={16} />
                    Executando…
                  </>
                ) : (
                  'Confirmar execução'
                )}
              </button>
            </div>
          </div>
        </Modal>
      ) : null}

      {resolvingOp ? (
        <ResolveOperationModal
          company={company}
          router={router}
          operation={resolvingOp}
          currentUser={currentUser}
          onClose={() => setResolvingOp(null)}
          onResolved={() => {
            setResolvingOp(null);
            setOpsRevision((value) => value + 1);
            onRouterChanged();
            notify('Pendência inconclusiva resolvida.');
          }}
        />
      ) : null}

      {reauthCallback ? (
        <ReauthModal
          currentUser={currentUser}
          onClose={() => setReauthCallback(null)}
          onReauthenticated={() => {
            const retry = reauthCallback;
            setReauthCallback(null);
            retry();
          }}
        />
      ) : null}
    </div>
  );
}

function CompanyRoutersWorkspace({
  company,
  currentUser,
  revision,
  onChanged,
  notify,
}) {
  const [localRevision, setLocalRevision] = useState(0);
  const [selectedRouterId, setSelectedRouterId] = useState('');
  const [editor, setEditor] = useState(null);

  const routersResource = useResource(
    `/companies/${company.id}/routers`,
    revision + localRevision,
  );
  const routers = routersResource.data?.items ?? [];
  const selectedRouter =
    routers.find((item) => String(item.id) === String(selectedRouterId)) ?? null;

  const isGlobalAdmin = currentUser.role === 'admin';
  const canOperate = isGlobalAdmin || company.role === 'operator';

  function refreshRouters(updatedRouter) {
    setLocalRevision((value) => value + 1);
    if (updatedRouter?.id) setSelectedRouterId(String(updatedRouter.id));
    onChanged();
  }

  return (
    <>
      <section className="panel router-section">
        <div className="list-toolbar">
          <div>
            <strong>{company.name}</strong>
            <div className="toolbar-description">
              Perfil nesta empresa: {companyRoleLabel(company.role)} ·{' '}
              {company.active ? 'Empresa ativa' : 'Empresa inativa'}
            </div>
          </div>
          {isGlobalAdmin ? (
            <button className="button button-success" onClick={() => setEditor({})}>
              <Plus size={17} />
              Novo equipamento
            </button>
          ) : null}
        </div>
        <ErrorBox error={routersResource.error} onRetry={routersResource.retry} />
        {!routersResource.data && routersResource.loading ? (
          <Loading />
        ) : routersResource.data ? (
          routers.length ? (
            <div className="router-grid" role="list" aria-label="Equipamentos da empresa">
              {routers.map((router) => {
                const isSelected = selectedRouter?.id === router.id;
                const connMeta = connectionStatusMeta(router.connectionStatus);
                return (
                  <div
                    key={router.id}
                    role="listitem"
                    className={`router-card-wrap ${isSelected ? 'is-selected' : ''}`}
                  >
                    <button
                      type="button"
                      className="router-card"
                      aria-pressed={isSelected}
                      onClick={() => setSelectedRouterId(String(router.id))}
                    >
                      <div className="router-card-top">
                        <strong>{router.name}</strong>
                        <span className={`badge badge-${connMeta.tone}`}>{connMeta.label}</span>
                      </div>
                      <span className="router-card-meta">
                        {brandLabel(router.brand)} {router.model} · {router.managementHost}:
                        {router.managementPort}
                      </span>
                      <span className="router-card-meta">
                        {router.active ? 'Ativo' : 'Inativo'} ·{' '}
                        {router.availableActions?.length
                          ? `${router.availableActions.length} ${
                              router.availableActions.length === 1 ? 'ação' : 'ações'
                            }`
                          : 'Sem ações aprovadas'}
                      </span>
                    </button>
                    {isGlobalAdmin ? (
                      <button
                        type="button"
                        className="icon-button router-card-edit"
                        aria-label={`Editar ${router.name}`}
                        onClick={() => setEditor(router)}
                      >
                        <Pencil size={15} />
                      </button>
                    ) : null}
                  </div>
                );
              })}
            </div>
          ) : (
            <Empty title="Nenhum equipamento cadastrado" icon={RouterIcon}>
              {isGlobalAdmin
                ? 'Cadastre um equipamento para testar conexão e habilitar ações.'
                : 'Nenhum equipamento disponível para esta empresa.'}
            </Empty>
          )
        ) : null}
      </section>

      {selectedRouter ? (
        <RouterWorkspace
          key={`${company.id}:${selectedRouter.id}`}
          company={company}
          router={selectedRouter}
          currentUser={currentUser}
          canOperate={canOperate}
          isGlobalAdmin={isGlobalAdmin}
          revision={revision + localRevision}
          onRouterChanged={refreshRouters}
          onEditRouter={(target) => setEditor(target)}
          notify={notify}
        />
      ) : routers.length > 0 ? (
        <section className="panel">
          <Empty title="Selecione um equipamento" icon={RouterIcon}>
            Escolha um equipamento acima para consultar conexão, executar ações e ver o histórico.
          </Empty>
        </section>
      ) : null}

      {editor ? (
        <RouterFormModal
          company={company}
          router={editor.id ? editor : null}
          currentUser={currentUser}
          onClose={() => setEditor(null)}
          onSaved={(saved, message) => {
            setEditor(null);
            refreshRouters(saved);
            notify(message);
          }}
        />
      ) : null}
    </>
  );
}

export default function Routers({ currentUser, revision, onChanged, notify }) {
  const companiesResource = useResource('/companies', revision);
  const companies = companiesResource.data?.items ?? [];
  const [selectedCompanyId, setSelectedCompanyId] = useState('');

  useEffect(() => {
    if (!companies.length) {
      if (selectedCompanyId) setSelectedCompanyId('');
      return;
    }
    if (
      selectedCompanyId &&
      !companies.some((item) => String(item.id) === String(selectedCompanyId))
    ) {
      setSelectedCompanyId('');
      return;
    }
    if (!selectedCompanyId && companies.length === 1) {
      setSelectedCompanyId(String(companies[0].id));
    }
  }, [companies, selectedCompanyId]);

  const selectedCompany =
    companies.find((item) => String(item.id) === String(selectedCompanyId)) ?? null;

  return (
    <>
      <div className="filter-bar">
        <div className="filter-control">
          <label htmlFor="router-company-select">Empresa</label>
          <select
            id="router-company-select"
            value={selectedCompany ? String(selectedCompany.id) : ''}
            onChange={(event) => setSelectedCompanyId(event.target.value)}
            disabled={!companiesResource.data && companiesResource.loading}
          >
            {companies.length !== 1 ? <option value="">Selecione uma empresa</option> : null}
            {companies.map((company) => (
              <option key={company.id} value={company.id}>
                {company.name}
                {!company.active ? ' (Inativa)' : ''}
              </option>
            ))}
          </select>
        </div>
      </div>

      <ErrorBox error={companiesResource.error} onRetry={companiesResource.retry} />

      {!companiesResource.data && companiesResource.loading ? (
        <Loading />
      ) : companies.length === 0 ? (
        <section className="panel">
          <Empty title="Nenhuma empresa disponível" icon={RouterIcon}>
            {currentUser.role === 'admin'
              ? 'Cadastre uma empresa na aba Empresas antes de gerenciar equipamentos.'
              : 'Você ainda não possui vínculo ativo com nenhuma empresa.'}
          </Empty>
        </section>
      ) : selectedCompany ? (
        <CompanyRoutersWorkspace
          key={selectedCompany.id}
          company={selectedCompany}
          currentUser={currentUser}
          revision={revision}
          onChanged={onChanged}
          notify={notify}
        />
      ) : (
        <section className="panel">
          <Empty title="Selecione uma empresa" icon={RouterIcon}>
            Escolha uma empresa para visualizar os equipamentos vinculados.
          </Empty>
        </section>
      )}
    </>
  );
}
