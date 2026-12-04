import { createSecurityAudit } from "../security-audit.mjs";

function runGuard(middleware, req, res) {
  return new Promise((resolve, reject) => {
    middleware(req, res, (err) => (err ? reject(err) : resolve()));
  });
}

export function installRouterOperationRoutes(
  api,
  { db, auth, operations, audit } = {},
) {
  if (!auth?.requireStrong || !auth?.requireAdmin) {
    throw new Error("Dependências de autenticação ausentes para operações.");
  }
  if (!operations) {
    throw new Error("Serviço de operações ausente.");
  }

  const recordAudit = audit ?? (db ? createSecurityAudit(db) : null);
  const runAudit = (req) =>
    recordAudit
      ? (tx, action, result, target) =>
          recordAudit(req, action, result, target, tx)
      : undefined;

  api.get(
    "/companies/:companyId/routers/:routerId/operations",
    async (req, res) => {
      const result = await operations.list({
        user: req.user,
        companyId: req.params.companyId,
        routerId: req.params.routerId,
        limit: req.query?.limit,
        offset: req.query?.offset,
      });
      res.json(result);
    },
  );

  api.post(
    "/companies/:companyId/routers/:routerId/operations",
    async (req, res) => {
      const { operation, created } = await operations.execute({
        user: req.user,
        companyId: req.params.companyId,
        routerId: req.params.routerId,
        body: req.body,
        onAudit: runAudit(req),
        requireStrong: () => runGuard(auth.requireStrong, req, res),
      });
      res.status(created ? 201 : 200).json(operation);
    },
  );

  api.post(
    "/operations/:operationId/resolve",
    async (req, res) => {
      const resolved = await operations.resolve({
        user: req.user,
        operationId: req.params.operationId,
        body: req.body,
        onAudit: runAudit(req),
        requireAdmin: () => runGuard(auth.requireAdmin, req, res),
        requireStrong: () => runGuard(auth.requireStrong, req, res),
      });
      res.json(resolved);
    },
  );

  api.post(
    "/companies/:companyId/routers/:routerId/operations/:operationId/resolve",
    async (req, res) => {
      const resolved = await operations.resolve({
        user: req.user,
        companyId: req.params.companyId,
        routerId: req.params.routerId,
        operationId: req.params.operationId,
        body: req.body,
        onAudit: runAudit(req),
        requireAdmin: () => runGuard(auth.requireAdmin, req, res),
        requireStrong: () => runGuard(auth.requireStrong, req, res),
      });
      res.json(resolved);
    },
  );
}
