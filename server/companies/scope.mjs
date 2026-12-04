import { HttpError } from "../errors.mjs";

const LOCK_CLAUSES = Object.freeze({
  share: " FOR SHARE",
  update: " FOR UPDATE",
  no_key_update: " FOR NO KEY UPDATE",
});

function lockClause(lock) {
  if (lock === null || lock === undefined) return "";
  const clause = LOCK_CLAUSES[lock];
  if (!clause) throw new Error(`Modo de lock inválido: ${String(lock)}`);
  return clause;
}

/**
 * Parses a positive 32-bit integer route/body identifier, throwing 404 when
 * malformed or out of range so PostgreSQL never receives a 22P02 input error.
 */
export function parsePositiveId(value, notFoundMessage = "Recurso não encontrado.") {
  let id;
  if (typeof value === "number") {
    id = value;
  } else if (typeof value === "string" && /^[0-9]+$/.test(value)) {
    id = Number(value);
  } else {
    throw new HttpError(404, notFoundMessage);
  }
  if (!Number.isSafeInteger(id) || id < 1 || id > 2147483647) {
    throw new HttpError(404, notFoundMessage);
  }
  return id;
}

/**
 * Resolves company access and effective role from PostgreSQL for the current
 * user. Accepts either the pool wrapper or a transactional client and an
 * optional row lock mode ('share' | 'update' | 'no_key_update').
 */
export async function resolveCompanyScope(
  executor,
  {
    user,
    companyId,
    requiredRoles = ["admin", "operator", "viewer"],
    lock = null,
    allowInactiveAdmin = true,
  } = {},
) {
  if (!user) throw new HttpError(401, "Entre para continuar.");
  if (!["admin", "company_member"].includes(user.role)) {
    throw new HttpError(403, "Acesso não autorizado.");
  }
  const {
    rows: [dbUser],
  } = await executor.query("SELECT role, status FROM users WHERE id=$1", [
    user.id,
  ]);
  if (!dbUser || dbUser.status !== "active") {
    throw new HttpError(401, "Entre novamente para continuar.");
  }
  if (dbUser.role !== user.role) {
    throw new HttpError(403, "Acesso não autorizado.");
  }
  const id = parsePositiveId(companyId, "Empresa não encontrada.");
  const clause = lockClause(lock);

  if (user.role === "admin") {
    const {
      rows: [company],
    } = await executor.query(
      `SELECT id, name, active FROM companies WHERE id=$1${clause}`,
      [id],
    );
    if (!company) throw new HttpError(404, "Empresa não encontrada.");
    if (!company.active && !allowInactiveAdmin) {
      throw new HttpError(409, "Empresa desativada.");
    }
    if (requiredRoles && !requiredRoles.includes("admin")) {
      throw new HttpError(403, "Acesso não autorizado.");
    }
    return {
      company: { id: company.id, name: company.name, active: company.active },
      role: "admin",
    };
  }

  const {
    rows: [row],
  } = await executor.query(
    `SELECT c.id, c.name, c.active, m.role
     FROM companies c
     JOIN company_memberships m ON m.company_id = c.id
     WHERE c.id=$1 AND m.user_id=$2 AND c.active=true${clause}`,
    [id, user.id],
  );
  if (!row) throw new HttpError(404, "Empresa não encontrada.");
  if (requiredRoles && !requiredRoles.includes(row.role)) {
    throw new HttpError(403, "Acesso não autorizado.");
  }
  return {
    company: { id: row.id, name: row.name, active: row.active },
    role: row.role,
  };
}

/**
 * Resolves company scope and verifies that the router belongs to that company
 * via the (company_id, id) pair. Supports independent company/router locks.
 */
export async function resolveRouterScope(
  executor,
  {
    user,
    companyId,
    routerId,
    requiredRoles = ["admin", "operator", "viewer"],
    lock = null,
    companyLock = lock,
    routerLock = lock,
    allowInactiveAdmin = true,
    requireActiveRouter = false,
  } = {},
) {
  const scope = await resolveCompanyScope(executor, {
    user,
    companyId,
    requiredRoles,
    lock: companyLock,
    allowInactiveAdmin,
  });
  const id = parsePositiveId(routerId, "Equipamento não encontrado.");
  const clause = lockClause(routerLock);
  const {
    rows: [router],
  } = await executor.query(
    `SELECT * FROM routers WHERE company_id=$1 AND id=$2${clause}`,
    [scope.company.id, id],
  );
  if (!router) throw new HttpError(404, "Equipamento não encontrado.");
  if (requireActiveRouter && !router.active) {
    throw new HttpError(409, "Equipamento desativado.");
  }
  return { ...scope, router };
}

/**
 * Express middleware binding req.companyScope for company-scoped routes.
 */
export function requireCompanyScope({
  db,
  roles = ["admin", "operator", "viewer"],
  allowInactiveAdmin = true,
  param = "companyId",
} = {}) {
  return async (req, _res, next) => {
    try {
      req.companyScope = await resolveCompanyScope(db, {
        user: req.user,
        companyId: req.params?.[param],
        requiredRoles: roles,
        allowInactiveAdmin,
      });
      next();
    } catch (error) {
      next(error);
    }
  };
}
