import { HttpError } from "../errors.mjs";
import { createSecurityAudit } from "../security-audit.mjs";
import {
  parsePositiveId,
  resolveCompanyScope,
  resolveRouterScope,
} from "../companies/scope.mjs";
import { createRouterService } from "./service.mjs";

export { createRouterService };

function runGuard(middleware, req, res) {
  return new Promise((resolve, reject) => {
    middleware(req, res, (err) => (err ? reject(err) : resolve()));
  });
}

export function installRouterRoutes(
  api,
  {
    db,
    auth,
    config,
    audit = createSecurityAudit(db),
    routerService = createRouterService({ db, config }),
    authorizeCompany = null,
    beforeRouterUpdate = null,
  },
) {
  async function authorizeCompanyScope({
    req,
    tx = null,
    companyId,
    allowedRoles = ["admin", "operator", "viewer"],
    requireActive = false,
    lock = null,
  }) {
    if (!authorizeCompany) {
      return resolveCompanyScope(tx ?? db, {
        user: req.user,
        companyId,
        requiredRoles: allowedRoles,
        lock,
        allowInactiveAdmin: !requireActive,
      });
    }
    const scope = await authorizeCompany({
      db,
      tx,
      req,
      user: req.user,
      companyId,
      allowedRoles,
      requireActive,
      lock,
    });
    if (!scope || !allowedRoles.includes(scope.role)) {
      throw new HttpError(403, "Permissão insuficiente.");
    }
    if (requireActive && scope.company && !scope.company.active) {
      throw new HttpError(409, "Empresa desativada.");
    }
    return scope;
  }

  async function authorizeRouterScope({
    req,
    tx = null,
    companyId,
    routerId,
    allowedRoles,
    requireActive = false,
    companyLock = null,
    routerLock = null,
  }) {
    let scope;
    if (!authorizeCompany) {
      scope = await resolveRouterScope(tx ?? db, {
        user: req.user,
        companyId,
        routerId,
        requiredRoles: ["admin", "operator", "viewer"],
        companyLock,
        routerLock,
        allowInactiveAdmin: !requireActive,
      });
    } else {
      scope = await authorizeCompanyScope({
        req,
        tx,
        companyId,
        allowedRoles: ["admin", "operator", "viewer"],
        requireActive,
        lock: companyLock,
      });
      const lockSql =
        routerLock === "update"
          ? " FOR UPDATE"
          : routerLock === "share"
            ? " FOR SHARE"
            : "";
      const {
        rows: [router],
      } = await (tx ?? db).query(
        `SELECT id FROM routers WHERE company_id=$1 AND id=$2${lockSql}`,
        [companyId, routerId],
      );
      if (!router) throw new HttpError(404, "Equipamento não encontrado.");
    }
    if (!allowedRoles.includes(scope.role)) {
      throw new HttpError(403, "Acesso não autorizado.");
    }
    return scope;
  }

  api.get("/companies/:companyId/routers", async (req, res) => {
    const companyId = parsePositiveId(req.params.companyId, "Empresa não encontrada.");
    await authorizeCompanyScope({
      req,
      companyId,
      allowedRoles: ["admin", "operator", "viewer"],
    });
    const items = await routerService.listRouters({ companyId });
    res.json({ items });
  });

  api.post("/companies/:companyId/routers", async (req, res) => {
    const companyId = parsePositiveId(req.params.companyId, "Empresa não encontrada.");
    await authorizeCompanyScope({
      req,
      companyId,
      allowedRoles: ["admin"],
      requireActive: true,
    });
    await runGuard(auth.requireStrong, req, res);
    const created = await db.transaction(async (tx) => {
      await authorizeCompanyScope({
        req,
        tx,
        companyId,
        allowedRoles: ["admin"],
        requireActive: true,
        lock: "share",
      });
      const router = await routerService.createRouter({ companyId, input: req.body, tx });
      await audit(req, "router.created", "success", router.id, tx);
      return router;
    });
    res.status(201).json(created);
  });

  api.patch("/companies/:companyId/routers/:routerId", async (req, res) => {
    const companyId = parsePositiveId(req.params.companyId, "Empresa não encontrada.");
    const routerId = parsePositiveId(req.params.routerId, "Equipamento não encontrado.");
    await authorizeRouterScope({
      req,
      companyId,
      routerId,
      allowedRoles: ["admin"],
    });
    await runGuard(auth.requireStrong, req, res);
    const updated = await db.transaction(async (tx) => {
      await authorizeRouterScope({
        req,
        tx,
        companyId,
        routerId,
        allowedRoles: ["admin"],
        companyLock: "share",
        routerLock: "update",
      });
      const router = await routerService.updateRouter({
        companyId,
        routerId,
        input: req.body,
        beforeRouterUpdate,
        tx,
      });
      await audit(req, "router.updated", "success", router.id, tx);
      return router;
    });
    res.json(updated);
  });

  api.post(
    "/companies/:companyId/routers/:routerId/connection-test",
    async (req, res) => {
      const companyId = parsePositiveId(req.params.companyId, "Empresa não encontrada.");
      const routerId = parsePositiveId(req.params.routerId, "Equipamento não encontrado.");
      await db.transaction(async (tx) => {
        await authorizeRouterScope({
          req,
          tx,
          companyId,
          routerId,
          allowedRoles: ["admin", "operator"],
          requireActive: true,
          companyLock: "share",
          routerLock: "share",
        });
        if (typeof beforeRouterUpdate === "function") {
          await beforeRouterUpdate({ tx, companyId, routerId });
        }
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
          beforeRouterUpdate,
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
