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

  // Leitura em tempo real das regras criadas pelo painel. Somente leitura: não cria
  // operação, não grava no equipamento e não exige autenticação recente.
  api.get(
    "/companies/:companyId/routers/:routerId/managed-rules",
    async (req, res) => {
      const controller = new AbortController();
      const onClose = () => {
        if (!res.writableFinished) controller.abort();
      };
      res.on("close", onClose);
      try {
        const result = await operations.listManagedRules({
          user: req.user,
          companyId: req.params.companyId,
          routerId: req.params.routerId,
          signal: controller.signal,
        });
        res.json(result);
      } finally {
        res.off("close", onClose);
      }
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
