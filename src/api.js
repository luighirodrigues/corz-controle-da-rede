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

export function roleLabel(role) { return role === 'admin' ? 'Administrador' : 'Leitor da rede'; }
