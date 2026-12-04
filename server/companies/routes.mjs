import { parsePositiveId } from "./scope.mjs";
import {
  createCompany,
  listCompaniesForUser,
  listCompanyMembers,
  removeCompanyMember,
  updateCompany,
  upsertCompanyMember,
  validateCompanyInput,
  validateCompanyRole,
} from "./repository.mjs";

export function installCompanyRoutes(api, { auth, db, audit }) {
  const adminGuard = [auth.requireAdmin, auth.requireStrong];

  api.get("/companies", async (req, res) => {
    const items = await listCompaniesForUser(db, req.user);
    res.json({ items });
  });

  api.post("/companies", auth.requireAdmin, async (req, res) => {
    const data = validateCompanyInput(req.body);
    const created = await db.transaction(async (client) => {
      const company = await createCompany(client, data);
      await audit(req, "company.created", "success", company.id, client);
      return company;
    });
    res.status(201).json(created);
  });

  api.patch("/companies/:companyId", auth.requireAdmin, async (req, res) => {
    const companyId = parsePositiveId(
      req.params.companyId,
      "Empresa não encontrada.",
    );
    const patch = validateCompanyInput(req.body, { partial: true });
    const updated = await db.transaction(async (client) => {
      const company = await updateCompany(client, companyId, patch);
      await audit(req, "company.updated", "success", company.id, client);
      return company;
    });
    res.json(updated);
  });

  api.get(
    "/companies/:companyId/members",
    auth.requireAdmin,
    async (req, res) => {
      const companyId = parsePositiveId(
        req.params.companyId,
        "Empresa não encontrada.",
      );
      const items = await listCompanyMembers(db, companyId);
      res.json({ items });
    },
  );

  api.put(
    "/companies/:companyId/members/:userId",
    ...adminGuard,
    async (req, res) => {
      const companyId = parsePositiveId(
        req.params.companyId,
        "Empresa não encontrada.",
      );
      const userId = parsePositiveId(
        req.params.userId,
        "Usuário não encontrado.",
      );
      const role = validateCompanyRole(req.body?.role);
      const member = await db.transaction(async (client) => {
        const saved = await upsertCompanyMember(client, {
          companyId,
          userId,
          role,
        });
        await audit(
          req,
          "company.member.updated",
          "success",
          saved.userId,
          client,
        );
        return saved;
      });
      res.json(member);
    },
  );

  api.delete(
    "/companies/:companyId/members/:userId",
    ...adminGuard,
    async (req, res) => {
      const companyId = parsePositiveId(
        req.params.companyId,
        "Empresa não encontrada.",
      );
      const userId = parsePositiveId(
        req.params.userId,
        "Usuário não encontrado.",
      );
      await db.transaction(async (client) => {
        const removed = await removeCompanyMember(client, {
          companyId,
          userId,
        });
        await audit(
          req,
          "company.member.removed",
          "success",
          removed.userId,
          client,
        );
      });
      res.json({ ok: true });
    },
  );
}
