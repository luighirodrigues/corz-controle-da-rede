import { HttpError, badRequest } from "../errors.mjs";

const COMPANY_ROLES = new Set(["viewer", "operator"]);

export function validateCompanyInput(body, { partial = false } = {}) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw badRequest("Dados da empresa inválidos.");
  }
  let name;
  if (!partial || body.name !== undefined) {
    const raw = typeof body.name === "string" ? body.name.trim() : "";
    if (raw.length < 2 || raw.length > 100 || /[\x00-\x1f]/.test(raw)) {
      throw badRequest(
        "Informe um nome válido para a empresa (2 a 100 caracteres).",
      );
    }
    name = raw;
  }
  let active;
  if (body.active !== undefined) {
    if (typeof body.active !== "boolean") {
      throw badRequest("Estado da empresa inválido.");
    }
    active = body.active;
  } else if (!partial) {
    active = true;
  }
  if (partial && name === undefined && active === undefined) {
    throw badRequest("Informe ao menos um campo para atualizar.");
  }
  return { name, active };
}

export function validateCompanyRole(role) {
  if (typeof role !== "string" || !COMPANY_ROLES.has(role)) {
    throw badRequest("Perfil da empresa inválido.");
  }
  return role;
}

export async function listCompaniesForUser(executor, user) {
  if (!user) throw new HttpError(401, "Entre para continuar.");
  if (user.role === "admin") {
    const { rows } = await executor.query(
      "SELECT id, name, active FROM companies ORDER BY id",
    );
    return rows.map((row) => ({
      id: row.id,
      name: row.name,
      active: row.active,
      role: "admin",
    }));
  }
  if (user.role === "company_member") {
    const { rows } = await executor.query(
      `SELECT c.id, c.name, c.active, m.role
       FROM companies c
       JOIN company_memberships m ON m.company_id = c.id
       WHERE m.user_id = $1 AND c.active = true
       ORDER BY c.id`,
      [user.id],
    );
    return rows.map((row) => ({
      id: row.id,
      name: row.name,
      active: row.active,
      role: row.role,
    }));
  }
  throw new HttpError(403, "Acesso não autorizado.");
}

export async function createCompany(executor, { name, active = true }) {
  const {
    rows: [row],
  } = await executor.query(
    "INSERT INTO companies(name, active) VALUES($1, $2) RETURNING id, name, active",
    [name, active],
  );
  return row;
}

export async function updateCompany(executor, companyId, { name, active }) {
  const {
    rows: [current],
  } = await executor.query(
    "SELECT id, name, active FROM companies WHERE id=$1 FOR UPDATE",
    [companyId],
  );
  if (!current) throw new HttpError(404, "Empresa não encontrada.");
  const nextName = name ?? current.name;
  const nextActive = active ?? current.active;
  const {
    rows: [updated],
  } = await executor.query(
    "UPDATE companies SET name=$1, active=$2, updated_at=now() WHERE id=$3 RETURNING id, name, active",
    [nextName, nextActive, current.id],
  );
  return updated;
}

export async function listCompanyMembers(executor, companyId) {
  const {
    rows: [company],
  } = await executor.query("SELECT id FROM companies WHERE id=$1", [companyId]);
  if (!company) throw new HttpError(404, "Empresa não encontrada.");
  const { rows } = await executor.query(
    'SELECT user_id AS "userId", role FROM company_memberships WHERE company_id=$1 ORDER BY user_id',
    [company.id],
  );
  return rows;
}

export async function upsertCompanyMember(
  executor,
  { companyId, userId, role },
) {
  const {
    rows: [company],
  } = await executor.query(
    "SELECT id, active FROM companies WHERE id=$1 FOR SHARE",
    [companyId],
  );
  if (!company) throw new HttpError(404, "Empresa não encontrada.");
  if (!company.active) throw new HttpError(409, "Empresa desativada.");

  const {
    rows: [target],
  } = await executor.query(
    "SELECT id, role FROM users WHERE id=$1 FOR UPDATE",
    [userId],
  );
  if (!target) throw new HttpError(404, "Usuário não encontrado.");
  if (target.role !== "company_member") {
    throw badRequest(
      "Apenas contas company_member podem ser vinculadas a empresas.",
    );
  }

  const {
    rows: [row],
  } = await executor.query(
    `INSERT INTO company_memberships(company_id, user_id, role)
     VALUES($1, $2, $3)
     ON CONFLICT (company_id, user_id)
     DO UPDATE SET role = EXCLUDED.role, updated_at = now()
     RETURNING user_id AS "userId", role`,
    [company.id, target.id, role],
  );
  return row;
}

export async function removeCompanyMember(executor, { companyId, userId }) {
  const {
    rows: [company],
  } = await executor.query("SELECT id FROM companies WHERE id=$1 FOR SHARE", [
    companyId,
  ]);
  if (!company) throw new HttpError(404, "Empresa não encontrada.");

  const {
    rows: [target],
  } = await executor.query("SELECT id FROM users WHERE id=$1 FOR SHARE", [
    userId,
  ]);
  if (!target) throw new HttpError(404, "Usuário não encontrado.");

  const {
    rows: [removed],
  } = await executor.query(
    'DELETE FROM company_memberships WHERE company_id=$1 AND user_id=$2 RETURNING user_id AS "userId"',
    [company.id, target.id],
  );
  if (!removed) throw new HttpError(404, "Vínculo não encontrado.");
  return removed;
}
