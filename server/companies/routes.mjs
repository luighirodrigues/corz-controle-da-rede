import { parsePositiveId, resolveCompanyScope } from "./scope.mjs";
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

function runGuard(middleware, req, res) {
  return new Promise((resolve, reject) => {
    middleware(req, res, (err) => (err ? reject(err) : resolve()));
  });
}

export function installCompanyRoutes(api, { auth, db, audit }) {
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

  api.patch("/companies/:companyId", async (req, res) => {
    const companyId = parsePositiveId(
      req.params.companyId,
      "Empresa não encontrada.",
    );
    await resolveCompanyScope(db, {
      user: req.user,
      companyId,
      requiredRoles: ["admin", "operator", "viewer"],
      allowInactiveAdmin: true,
    });
    await runGuard(auth.requireAdmin, req, res);
    const patch = validateCompanyInput(req.body, { partial: true });
    const updated = await db.transaction(async (client) => {
      await resolveCompanyScope(client, {
        user: req.user,
        companyId,
        requiredRoles: ["admin"],
        lock: "update",
        allowInactiveAdmin: true,
      });
      const company = await updateCompany(client, companyId, patch);
      await audit(req, "company.updated", "success", company.id, client);
      return company;
    });
    res.json(updated);
  });

  api.get(
    "/companies/:companyId/members",
    async (req, res) => {
      const companyId = parsePositiveId(
        req.params.companyId,
        "Empresa não encontrada.",
      );
      await resolveCompanyScope(db, {
        user: req.user,
        companyId,
        requiredRoles: ["admin", "operator", "viewer"],
        allowInactiveAdmin: true,
      });
      await runGuard(auth.requireAdmin, req, res);
      const items = await listCompanyMembers(db, companyId);
      res.json({ items });
    },
  );

  api.put(
    "/companies/:companyId/members/:userId",
    async (req, res) => {
      const companyId = parsePositiveId(
        req.params.companyId,
        "Empresa não encontrada.",
      );
      await resolveCompanyScope(db, {
        user: req.user,
        companyId,
        requiredRoles: ["admin", "operator", "viewer"],
        allowInactiveAdmin: true,
      });
      await runGuard(auth.requireAdmin, req, res);
      await runGuard(auth.requireStrong, req, res);
      const userId = parsePositiveId(
        req.params.userId,
        "Usuário não encontrado.",
      );
      const role = validateCompanyRole(req.body?.role);
      const member = await db.transaction(async (client) => {
        await resolveCompanyScope(client, {
          user: req.user,
          companyId,
          requiredRoles: ["admin"],
          lock: "share",
          allowInactiveAdmin: false,
        });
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
    async (req, res) => {
      const companyId = parsePositiveId(
        req.params.companyId,
        "Empresa não encontrada.",
      );
      await resolveCompanyScope(db, {
        user: req.user,
        companyId,
        requiredRoles: ["admin", "operator", "viewer"],
        allowInactiveAdmin: true,
      });
      await runGuard(auth.requireAdmin, req, res);
      await runGuard(auth.requireStrong, req, res);
      const userId = parsePositiveId(
        req.params.userId,
        "Usuário não encontrado.",
      );
      await db.transaction(async (client) => {
        await resolveCompanyScope(client, {
          user: req.user,
          companyId,
          requiredRoles: ["admin"],
          lock: "share",
          allowInactiveAdmin: true,
        });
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
