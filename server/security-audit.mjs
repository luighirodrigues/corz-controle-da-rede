import { randomUUID } from "node:crypto";

const RETENTION_MS = 90 * 86400000;

export function createSecurityAudit(db) {
  return async (req, action, result = "success", target = null, client = null) => {
    const exec = client ?? db;
    await exec.query("DELETE FROM security_audit WHERE at<$1", [
      Date.now() - RETENTION_MS,
    ]);
    await exec.query(
      "INSERT INTO security_audit(at,actor,target,action,result,ip,request_id) VALUES($1,$2,$3,$4,$5,$6,$7)",
      [
        Date.now(),
        req.user?.id ?? null,
        target,
        action,
        result,
        req.ip ?? "local",
        req.requestId ?? randomUUID(),
      ],
    );
  };
}

// Tentativas negadas de usuários autenticados. Requisições sem sessão (401) ficam só no
// log de acesso: registrá-las deixaria qualquer anônimo encher a tabela.
export const ACCESS_DENIED_ACTION = "access.denied";
const DEFAULT_DEDUPE_WINDOW_MS = 10 * 60 * 1000;
const DEFAULT_MAX_TRACKED = 5000;
// Parâmetros de rota que identificam o recurso pedido. `/users/:id` é um usuário.
const ID_PARAMS = Object.freeze({
  companyId: "companyId",
  routerId: "routerId",
  operationId: "operationId",
  userId: "userId",
  id: "userId",
});

// Motivo da negação, ou null quando a resposta não é uma tentativa negada:
// - 403 de usuário autenticado: falta de papel/capacidade ou formulário (CSRF) inválido.
//   O pedido de reautenticação (REAUTH_REQUIRED) faz parte do fluxo normal e não conta.
// - 404 de usuário não administrador numa rota com ID no caminho: recurso fora do escopo
//   (ou inexistente, o que o painel não distingue de propósito). Administrador global
//   enxerga tudo, então um 404 dele é só recurso inexistente. A rota não encontrada
//   (sem `req.route`) também não conta.
export function classifyAccessDenial(error, req) {
  if (!req?.user) return null;
  const status = Number(error?.status);
  if (status === 403) {
    if (error?.code === "REAUTH_REQUIRED") return null;
    return error?.code === "CSRF_INVALID" ? "csrf" : "forbidden";
  }
  if (status === 404 && req.user.role !== "admin" && req.route?.path) {
    const ids = extractRouteIds(req.route.path, req.path);
    return Object.keys(ids).length > 0 ? "out_of_scope" : null;
  }
  return null;
}

// O Express 5 já limpou `req.params` quando o erro chega ao tratador do roteador, mas
// mantém `req.route`: os IDs saem do alinhamento entre o padrão da rota e o caminho.
// Valor que não é inteiro positivo de 32 bits vira "invalid" (nunca o texto enviado).
export function extractRouteIds(routePath, path) {
  const ids = {};
  if (typeof routePath !== "string" || typeof path !== "string") return ids;
  const pattern = routePath.split("/");
  const actual = path.split("/");
  if (pattern.length !== actual.length) return ids;
  pattern.forEach((segment, index) => {
    if (!segment.startsWith(":")) return;
    const key = ID_PARAMS[segment.slice(1)];
    if (!key) return;
    const raw = actual[index];
    const value = /^[0-9]{1,10}$/.test(raw) ? Number(raw) : NaN;
    ids[key] = Number.isSafeInteger(value) && value >= 1 && value <= 2147483647
      ? value
      : "invalid";
  });
  return ids;
}

// Caminho sem rota casada (ex.: CSRF barrado antes do roteamento): números viram `:id`
// e o resto é limitado a caracteres seguros, para nunca gravar texto arbitrário.
function sanitizePath(path) {
  if (typeof path !== "string") return null;
  return path
    .split("/")
    .slice(0, 12)
    .map((segment) =>
      /^[0-9]+$/.test(segment) ? ":id" : segment.replace(/[^A-Za-z0-9._-]/g, "").slice(0, 40),
    )
    .join("/")
    .slice(0, 200);
}

export function createAccessDeniedAudit({
  db,
  now = () => Date.now(),
  windowMs = DEFAULT_DEDUPE_WINDOW_MS,
  maxTracked = DEFAULT_MAX_TRACKED,
  logger = console,
} = {}) {
  // Mesma tentativa (usuário, método, rota, status, motivo e IDs) dentro da janela atualiza
  // a contagem da linha já gravada em vez de criar outra: uma tela que repete a chamada
  // negada não enche a auditoria, e a contagem não se perde.
  const recent = new Map();

  function forget(at) {
    for (const [key, entry] of recent) {
      if (recent.size <= maxTracked && at - entry.firstAt < windowMs) break;
      recent.delete(key);
    }
  }

  async function record(req, error) {
    const reason = classifyAccessDenial(error, req);
    if (!reason) return null;
    const at = now();
    const routePattern = req.route?.path ? `${req.baseUrl ?? ""}${req.route.path}` : null;
    const ids = req.route?.path ? extractRouteIds(req.route.path, req.path) : {};
    const detail = {
      method: String(req.method ?? "").toUpperCase().slice(0, 10),
      route: routePattern,
      ...(routePattern ? {} : { path: sanitizePath(`${req.baseUrl ?? ""}${req.path ?? ""}`) }),
      status: Number(error.status),
      reason,
      ...ids,
      count: 1,
      firstAt: at,
      lastAt: at,
    };
    const key = JSON.stringify([
      req.user.id,
      detail.method,
      detail.route ?? detail.path,
      detail.status,
      reason,
      ids.companyId ?? null,
      ids.routerId ?? null,
      ids.operationId ?? null,
      ids.userId ?? null,
    ]);

    const previous = recent.get(key);
    if (previous && at - previous.firstAt < windowMs) {
      previous.count += 1;
      const { rowCount } = await db.query(
        `UPDATE security_audit
         SET detail = detail || jsonb_build_object('count', $2::int, 'lastAt', $3::bigint)
         WHERE id=$1 AND action=$4`,
        [previous.id, previous.count, at, ACCESS_DENIED_ACTION],
      );
      if (rowCount > 0) return { id: previous.id, count: previous.count };
    }

    await db.query("DELETE FROM security_audit WHERE at<$1", [at - RETENTION_MS]);
    const target = typeof ids.routerId === "number"
      ? ids.routerId
      : typeof ids.companyId === "number"
        ? ids.companyId
        : typeof ids.userId === "number"
          ? ids.userId
          : null;
    const {
      rows: [row],
    } = await db.query(
      `INSERT INTO security_audit(at,actor,target,action,result,ip,request_id,detail)
       VALUES($1,$2,$3,$4,'denied',$5,$6,$7::jsonb)
       RETURNING id`,
      [
        at,
        req.user.id,
        target,
        ACCESS_DENIED_ACTION,
        req.ip ?? "local",
        req.requestId ?? randomUUID(),
        JSON.stringify(detail),
      ],
    );
    recent.delete(key);
    recent.set(key, { id: row.id, firstAt: at, count: 1 });
    forget(at);
    return { id: row.id, count: 1 };
  }

  // Tratador de erro do roteador da API: registra e repassa o mesmo erro. Falha ao gravar
  // a auditoria nunca muda a resposta da negação.
  function middleware(error, req, _res, next) {
    record(req, error).then(
      () => next(error),
      () => {
        logger?.error?.("Falha ao registrar tentativa de acesso negada na auditoria.");
        next(error);
      },
    );
  }

  return { record, middleware };
}
