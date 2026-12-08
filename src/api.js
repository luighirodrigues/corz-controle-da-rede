let csrfToken = null;

export function setSession(session) {
  csrfToken = session?.csrfToken ?? null;
}

export async function api(path, options = {}) {
  const { body, signal, ...rest } = options;
  const method = options.method ?? 'GET';
  const response = await fetch(`/api${path}`, {
    ...rest,
    method,
    signal,
    credentials: 'same-origin',
    headers: {
      Accept: 'application/json',
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      ...(method !== 'GET' && csrfToken ? { 'X-CSRF-Token': csrfToken } : {}),
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    if (response.status === 401 && data.code !== 'AUTH_CREDENTIALS_INVALID' && path !== '/login') window.dispatchEvent(new Event('session-expired'));
    const error = new Error(data.error || 'Não foi possível concluir a solicitação. Tente novamente.');
    error.status = response.status;
    error.code = data.code ?? null;
    error.data = data;
    throw error;
  }
  return data;
}

export function queryString(filters) {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(filters)) {
    if (value !== '' && value !== undefined && value !== null) query.set(key, String(value));
  }
  return `?${query}`;
}

export const number = (value = 0) => new Intl.NumberFormat('pt-BR').format(value);
export const dateTime = (value) => value ? new Intl.DateTimeFormat('pt-BR', {
  dateStyle: 'short', timeStyle: 'short', timeZone: 'America/Sao_Paulo',
}).format(new Date(value)) : '—';

const brasiliaDay = new Intl.DateTimeFormat('pt-BR', { day: '2-digit', month: '2-digit', timeZone: 'America/Sao_Paulo' });
export const shortDate = (value) => brasiliaDay.format(new Date(value));

/** 375 -> "6h15"; 45 -> "45 min"; 0 -> "0 min". */
export function duration(minutes = 0) {
  const hours = Math.floor(minutes / 60), rest = minutes % 60;
  return hours ? `${hours}h${rest ? String(rest).padStart(2, '0') : ''}` : `${rest} min`;
}
/** Spoken form for aria-labels: "6 horas e 15 minutos". */
export function durationWords(minutes = 0) {
  const hours = Math.floor(minutes / 60), rest = minutes % 60;
  const parts = [];
  if (hours) parts.push(`${hours} ${hours === 1 ? 'hora' : 'horas'}`);
  if (rest || !hours) parts.push(`${rest} ${rest === 1 ? 'minuto' : 'minutos'}`);
  return parts.join(' e ');
}

export const ACTIVE_WINDOW_MS = 15 * 60000;
/** Presence of a device from its last query. `reference` is the last resolvedor DNS collection (ms), so a stale collection never shows people as active. */
export function presence(lastSeen, reference = Date.now()) {
  if (!lastSeen) return { active: false, label: 'Sem consultas registradas' };
  const age = Math.max(0, reference - Date.parse(lastSeen));
  if (age < ACTIVE_WINDOW_MS) return { active: true, label: 'Ativo agora' };
  if (age < 3600000) return { active: false, label: `Visto há ${Math.floor(age / 60000)} min` };
  if (age < 86400000) return { active: false, label: `Visto há ${Math.floor(age / 3600000)} h` };
  return { active: false, label: `Visto ${shortDate(lastSeen)}` };
}

export function roleLabel(role) {
  if (role === 'admin') return 'Administrador';
  if (role === 'company_member') return 'Membro de empresa';
  return 'Leitor da rede';
}

export function companyRoleLabel(role) {
  if (role === 'admin') return 'Administrador';
  if (role === 'operator') return 'Operador';
  return 'Leitor';
}

export function isReauthError(error) {
  return Boolean(
    error &&
    error.status === 403 &&
    (error.code === 'REAUTH_REQUIRED' || /reautent/i.test(error.message ?? ''))
  );
}

const CONNECTION_STATUSES = {
  untested: { label: 'Não testado', tone: 'neutral' },
  valid: { label: 'Conexão validada', tone: 'green' },
  no_route: { label: 'Sem rota', tone: 'red' },
  identity_mismatch: { label: 'Identidade divergente', tone: 'red' },
  auth_failed: { label: 'Falha de autenticação', tone: 'red' },
  unsupported_version: { label: 'Versão sem suporte', tone: 'amber' },
  timeout: { label: 'Tempo esgotado', tone: 'amber' },
  error: { label: 'Erro de conexão', tone: 'red' },
};

export function connectionStatusMeta(status) {
  return CONNECTION_STATUSES[status] ?? { label: status || 'Desconhecido', tone: 'neutral' };
}

const OPERATION_TYPES = {
  conntrack_clear: 'Limpar conntrack',
  port_forward: 'Redirecionar porta',
  dmz: 'Configurar DMZ',
  port_forward_remove: 'Remover redirecionamento',
  dmz_remove: 'Desativar DMZ',
};

export function operationTypeLabel(type) {
  return OPERATION_TYPES[type] ?? type;
}

const OPERATION_STATUSES = {
  running: { label: 'Em execução', tone: 'amber' },
  confirmed: { label: 'Alteração confirmada', tone: 'green' },
  failed: { label: 'Falhou', tone: 'red' },
  inconclusive: { label: 'Resultado inconclusivo', tone: 'amber' },
};

export function operationStatusMeta(status) {
  return OPERATION_STATUSES[status] ?? { label: status || 'Desconhecido', tone: 'neutral' };
}

// Rótulo curto do código do resultado, mostrado antes da mensagem no histórico de operações.
const OPERATION_RESULT_CODES = {
  interrupted_before_send: 'Interrompida antes do envio',
  interrupted: 'Interrompida',
  verification_failed: 'Verificação não confirmou',
  post_send_timeout: 'Tempo esgotado após o envio',
  post_send_error: 'Falha após o envio',
};

export function operationResultCodeLabel(code) {
  return OPERATION_RESULT_CODES[code] ?? null;
}

export function newIdempotencyKey() {
  if (globalThis.crypto?.randomUUID) return globalThis.crypto.randomUUID();
  return `${Date.now().toString(16)}-${Math.random().toString(16).slice(2)}-${Math.random().toString(16).slice(2)}`;
}
