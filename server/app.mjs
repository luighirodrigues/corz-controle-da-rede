import express from "express";
import helmet from "helmet";
import {
  createAuth,
  safeEqual,
} from "./auth.mjs";
import { authorize } from "./authorization.mjs";
import { HttpError } from "./errors.mjs";
import { USERNAME_UNIQUE_INDEX } from "./postgres.mjs";
import { installAuthRoutes } from "./auth/routes.mjs";
import { installCompanyRoutes } from "./companies/routes.mjs";
import {
  createRouterService,
  installRouterRoutes,
} from "./routers/routes.mjs";
import { createRouterOperations } from "./routers/operations.mjs";
import { installRouterOperationRoutes } from "./routers/operation-routes.mjs";
import { randomUUID } from "node:crypto";
import { validateHiddenDomains } from "./insights.mjs";
import { createAccessDeniedAudit } from "./security-audit.mjs";

export function createApp({
  config,
  db,
  resolver,
  sync,
  blocks,
  routerAdapters = null,
  routerService = createRouterService({ db, config, adapters: routerAdapters }),
  routerOperations = null,
  beforeRouterUpdate = null,
}) {
  const app = express();
  app.set("trust proxy", config.trustedProxies ?? []);
  app.use((req, res, next) => {
    req.requestId = randomUUID();
    res.setHeader("X-Request-ID", req.requestId);
    next();
  });
  app.disable("x-powered-by");
  app.use(
    helmet({
      contentSecurityPolicy:
        config.nodeEnv === "development"
          ? false
          : {
              directives: {
                upgradeInsecureRequests: config.appOrigin.startsWith("http:")
                  ? null
                  : [],
              },
            },
    }),
  );
  const auth = createAuth({ config, db }),
    api = express.Router();
  app.use("/api", api);
  api.use((_req, res, next) => {
    res.setHeader("Cache-Control", "no-store");
    next();
  });
  api.use((req, _res, next) => {
    if (["POST", "PATCH", "DELETE", "PUT"].includes(req.method)) {
      if (req.get("origin") !== config.appOrigin)
        return next(new HttpError(403, "Origem não autorizada."));
      if (
        req.get("content-length") &&
        req.get("content-length") !== "0" &&
        !req.is("application/json")
      )
        return next(new HttpError(415, "Envie os dados em JSON."));
    }
    next();
  });
  api.use(express.json({ limit: "16kb", strict: true }));
  api.use(auth.middleware);
  api.use((req, _res, next) => {
    if (
      ["POST", "PATCH", "DELETE", "PUT"].includes(req.method) &&
      req.user &&
      !safeEqual(req.get("x-csrf-token"), req.session.csrf)
    )
      return next(
        Object.assign(
          new HttpError(403, "Sessão de formulário inválida. Atualize a página."),
          { code: "CSRF_INVALID" },
        ),
      );
    next();
  });
  const { audit } = installAuthRoutes(api, { auth, config, db });
  api.use(auth.requireUser);
  const operations =
    routerOperations ?? createRouterOperations({ db, routerService });
  const routerUpdateGuard = beforeRouterUpdate ?? operations.beforeRouterUpdate;
  installCompanyRoutes(api, { auth, db, audit });
  installRouterRoutes(api, {
    db,
    auth,
    config,
    audit,
    routerService,
    beforeRouterUpdate: routerUpdateGuard,
  });
  installRouterOperationRoutes(api, {
    db,
    auth,
    operations,
    audit,
  });
  api.get("/status", authorize("network.read"), async (_req, res) => {
    let connection;
    if (resolver.connectionStatus) {
      resolver.refreshStatus();
      connection = resolver.connectionStatus();
    } else {
      try {
        const data = await resolver.status();
        connection = {
          connected: true,
          version: data.version,
          protectionEnabled: data.protection_enabled,
          error: null,
        };
      } catch (error) {
        connection = {
          connected: false,
          version: null,
          protectionEnabled: null,
          error: error.message,
        };
      }
    }
    res.json({
      resolver: connection,
      sync: await sync.status(),
      retentionDays: config.retentionDays,
    });
  });
  api.get("/clients", authorize("network.read"), async (_req, res) =>
    res.json({ items: await db.clients() }),
  );
  api.get("/overview", authorize("network.read"), async (req, res) =>
    res.json(await db.overview(req.query)),
  );
  api.get("/insights", authorize("network.read"), async (req, res) =>
    res.json(await db.insights(req.query)),
  );
  api.get("/latency", authorize("network.read"), async (req, res) =>
    res.json(await db.latency(req.query)),
  );
  api.get("/client-activity", authorize("network.read"), async (req, res) =>
    res.json(await db.clientActivity(req.query)),
  );
  api.get("/client-day", authorize("network.read"), async (req, res) =>
    res.json(await db.clientDay(req.query)),
  );
  api.get("/hidden-domains", authorize("network.read"), async (_req, res) =>
    res.json({ items: await db.hiddenDomains() }),
  );
  api.put("/hidden-domains", auth.requireAdmin, async (req, res) => {
    const items = validateHiddenDomains(req.body?.items);
    await db.setHiddenDomains(items);
    await audit(req, "hidden.update");
    res.json({ items });
  });
  api.put("/client-alias", auth.requireAdmin, async (req, res) => {
    const result = await db.setClientAlias(req.body?.client, req.body?.name);
    await audit(req, "client.alias");
    res.json(result);
  });
  api.get("/domains", authorize("network.read"), async (req, res) => {
    const result = await db.domains(req.query);
    const rules = await db.getState("rulesCache", []);
    const simple = blocks.cachedDomains?.(rules) ?? new Set();
    result.items = result.items.map((row) => ({
      ...row,
      isBlocked: [...simple].some(
        (domain) => row.domain === domain || row.domain.endsWith(`.${domain}`),
      ),
    }));
    res.json(result);
  });
  api.get("/site-clients", authorize("network.read"), async (req, res) => {
    const result = await db.siteClients(req.query);
    const rules = await db.getState("rulesCache", []);
    const simple = blocks.cachedDomains?.(rules) ?? new Set();
    res.json({
      ...result,
      isBlocked: [...simple].some(
        (domain) =>
          result.domain === domain || result.domain.endsWith(`.${domain}`),
      ),
    });
  });
  api.post("/sync", auth.requireAdmin, async (_req, res) => {
    await sync.run();
    res.json({ ok: true });
  });
  api.get("/blocks", authorize("network.read"), async (_req, res) =>
    res.json(await blocks.list()),
  );
  api.post("/blocks", auth.requireAdmin, async (req, res) => {
    const result = await blocks.add(req.body?.domain, req.user);
    await audit(req, "rule.add");
    res.json(result);
  });
  api.delete("/blocks", auth.requireAdmin, async (req, res) => {
    const result = await blocks.remove(
      req.body?.domain,
      req.body?.rule,
      req.user,
    );
    await audit(req, "rule.remove");
    res.json(result);
  });
  api.get("/audit", auth.requireAdmin, async (_req, res) =>
    res.json({ items: await db.audit() }),
  );
  api.use((_req, _res, next) =>
    next(new HttpError(404, "Rota não encontrada.")),
  );
  // Tentativas negadas (403 e 404 fora do escopo) de usuários autenticados entram na
  // auditoria de segurança antes de a resposta sair.
  api.use(createAccessDeniedAudit({ db }).middleware);
  app.use((error, _req, res, _next) => {
    // Only the case-insensitive login index maps to the expected 409. Any other
    // constraint violation stays a generic 500 without database details.
    const duplicateUsername =
      error?.code === "23505" && error?.constraint === USERNAME_UNIQUE_INDEX;
    const status = duplicateUsername ? 409 : error.status ?? 500;
    let message = duplicateUsername
      ? "Este login já está em uso."
      : status === 500
        ? "Ocorreu um erro interno."
        : error.message;
    if (error.type === "entity.parse.failed") message = "JSON inválido.";
    res
      .status(status)
      .json({
        error: message,
        ...(error.code === "AUTH_CREDENTIALS_INVALID"
          ? { code: error.code }
          : {}),
      });
  });
  return app;
}
