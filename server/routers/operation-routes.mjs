import { createSecurityAudit } from "../security-audit.mjs";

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
    auth.requireStrong,
    async (req, res) => {
      const { operation, created } = await operations.execute({
        user: req.user,
        companyId: req.params.companyId,
        routerId: req.params.routerId,
        body: req.body,
        onAudit: runAudit(req),
      });
      res.status(created ? 201 : 200).json(operation);
    },
  );

  api.post(
    "/operations/:operationId/resolve",
    auth.requireAdmin,
    auth.requireStrong,
    async (req, res) => {
      const resolved = await operations.resolve({
        user: req.user,
        operationId: req.params.operationId,
        body: req.body,
        onAudit: runAudit(req),
      });
      res.json(resolved);
    },
  );
}
