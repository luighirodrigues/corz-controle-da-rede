import { HttpError } from "../errors.mjs";
import { createSecurityAudit } from "../security-audit.mjs";
import { createRouterService } from "./service.mjs";

export { createRouterService };

function parsePositiveId(raw) {
  if (typeof raw !== "string" || !/^[0-9]+$/.test(raw)) {
    throw new HttpError(404, "Recurso não encontrado.");
  }
  const id = Number(raw);
  if (!Number.isSafeInteger(id) || id < 1 || id > 2147483647) {
    throw new HttpError(404, "Recurso não encontrado.");
  }
  return id;
}

async function defaultAuthorizeCompany({
  db,
  tx = null,
  user,
  companyId,
  allowedRoles = ["admin", "operator", "viewer"],
  requireActive = false,
}) {
  if (!user) throw new HttpError(401, "Entre para continuar.");
  const exec = tx ?? db;
  const {
    rows: [company],
  } = await exec.query("SELECT id, name, active FROM companies WHERE id = $1", [
    companyId,
  ]);
  if (!company) throw new HttpError(404, "Empresa não encontrada.");

  if (user.role === "admin") {
    if (requireActive && !company.active) {
      throw new HttpError(409, "Empresa desativada.");
    }
    if (!allowedRoles.includes("admin")) {
      throw new HttpError(403, "Permissão insuficiente.");
    }
    return { company, role: "admin" };
  }

  if (user.role !== "company_member") {
    // Global viewer or unknown role has no access to company router inventory.
    throw new HttpError(404, "Empresa não encontrada.");
  }

  const {
    rows: [membership],
  } = await exec.query(
    "SELECT role FROM company_memberships WHERE company_id = $1 AND user_id = $2",
    [companyId, user.id],
  );
  if (!company.active || !membership) {
    throw new HttpError(404, "Empresa não encontrada.");
  }
  if (!allowedRoles.includes(membership.role)) {
    throw new HttpError(403, "Permissão insuficiente.");
  }
  return { company, role: membership.role };
}

export function installRouterRoutes(
  api,
  {
    db,
    auth,
    config,
    routerService = createRouterService({ db, config }),
    authorizeCompany = null,
    beforeRouterUpdate = null,
  },
) {
  const audit = createSecurityAudit(db);
  const checkCompany = authorizeCompany ?? defaultAuthorizeCompany;

  async function authorizeScope({ req, tx = null, companyId, allowedRoles, requireActive = false }) {
    const scope = await checkCompany({
      db,
      tx,
      req,
      user: req.user,
      companyId,
      allowedRoles,
      requireActive,
    });
    if (!scope || !allowedRoles.includes(scope.role)) {
      throw new HttpError(403, "Permissão insuficiente.");
    }
    if (requireActive && scope.company && !scope.company.active) {
      throw new HttpError(409, "Empresa desativada.");
    }
    return scope;
  }

  api.get("/companies/:companyId/routers", async (req, res) => {
    const companyId = parsePositiveId(req.params.companyId);
    await authorizeScope({
      req,
      companyId,
      allowedRoles: ["admin", "operator", "viewer"],
    });
    const items = await routerService.listRouters({ companyId });
    res.json({ items });
  });

  api.post("/companies/:companyId/routers", auth.requireStrong, async (req, res) => {
    const companyId = parsePositiveId(req.params.companyId);
    const created = await db.transaction(async (tx) => {
      await authorizeScope({
        req,
        tx,
        companyId,
        allowedRoles: ["admin"],
        requireActive: true,
      });
      return routerService.createRouter({ companyId, input: req.body, tx });
    });
    await audit(req, "router.created", "success", created.id);
    res.status(201).json(created);
  });

  api.patch("/companies/:companyId/routers/:routerId", auth.requireStrong, async (req, res) => {
    const companyId = parsePositiveId(req.params.companyId);
    const routerId = parsePositiveId(req.params.routerId);
    const updated = await db.transaction(async (tx) => {
      await authorizeScope({
        req,
        tx,
        companyId,
        allowedRoles: ["admin"],
      });
      return routerService.updateRouter({
        companyId,
        routerId,
        input: req.body,
        beforeRouterUpdate,
        tx,
      });
    });
    await audit(req, "router.updated", "success", updated.id);
    res.json(updated);
  });

  api.post(
    "/companies/:companyId/routers/:routerId/connection-test",
    async (req, res) => {
      const companyId = parsePositiveId(req.params.companyId);
      const routerId = parsePositiveId(req.params.routerId);
      await authorizeScope({
        req,
        companyId,
        allowedRoles: ["admin", "operator"],
        requireActive: true,
      });

      const controller = new AbortController();
      const onClose = () => {
        if (!res.writableFinished) controller.abort();
      };
      res.on("close", onClose);
      try {
        const updated = await routerService.testConnection({
          companyId,
          routerId,
          signal: controller.signal,
        });
        await audit(
          req,
          "router.connection_test",
          updated.connectionStatus === "valid" ? "success" : "failure",
          updated.id,
        );
        res.json(updated);
      } finally {
        res.off("close", onClose);
      }
    },
  );
}
