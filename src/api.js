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

export function roleLabel(role) { return role === 'admin' ? 'Administrador' : 'Leitor da rede'; }
