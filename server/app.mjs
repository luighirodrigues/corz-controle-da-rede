import express from "express";
import helmet from "helmet";
import {
  createAuth,
  safeEqual,
} from "./auth.mjs";
import { HttpError } from "./errors.mjs";
import { installAuthRoutes } from "./auth/routes.mjs";
import { randomUUID } from "node:crypto";
import { validateHiddenDomains } from "./insights.mjs";

export function createApp({ config, db, resolver, sync, blocks }) {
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
        new HttpError(403, "Sessão de formulário inválida. Atualize a página."),
      );
    next();
  });
  const { audit } = installAuthRoutes(api, { auth, config, db });
  api.use(auth.requireUser);
  api.get("/status", async (_req, res) => {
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
      sync: sync.status(),
      retentionDays: config.retentionDays,
    });
  });
  api.get("/clients", (_req, res) => res.json({ items: db.clients() }));
  api.get("/overview", (req, res) => res.json(db.overview(req.query)));
  api.get("/insights", (req, res) => res.json(db.insights(req.query)));
  api.get("/latency", (req, res) => res.json(db.latency(req.query)));
  api.get("/client-activity", (req, res) =>
    res.json(db.clientActivity(req.query)),
  );
  api.get("/client-day", (req, res) => res.json(db.clientDay(req.query)));
  api.get("/hidden-domains", (_req, res) =>
    res.json({ items: db.hiddenDomains() }),
  );
  api.put("/hidden-domains", auth.requireAdmin, (req, res) => {
    const items = validateHiddenDomains(req.body?.items);
    db.setHiddenDomains(items);
    audit(req, "hidden.update");
    res.json({ items });
  });
  api.put("/client-alias", auth.requireAdmin, (req, res) => {
    const result = db.setClientAlias(req.body?.client, req.body?.name);
    audit(req, "client.alias");
    res.json(result);
  });
  api.get("/domains", (req, res) => {
    const result = db.domains(req.query);
    const rules = db.getState("rulesCache", []);
    const simple = blocks.cachedDomains?.(rules) ?? new Set();
    result.items = result.items.map((row) => ({
      ...row,
      isBlocked: [...simple].some(
        (domain) => row.domain === domain || row.domain.endsWith(`.${domain}`),
      ),
    }));
    res.json(result);
  });
  api.get("/site-clients", (req, res) => {
    const result = db.siteClients(req.query);
    const rules = db.getState("rulesCache", []);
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
  api.get("/blocks", async (_req, res) => res.json(await blocks.list()));
  api.post("/blocks", auth.requireAdmin, async (req, res) => {
    const result = await blocks.add(req.body?.domain, req.user);
    audit(req, "rule.add");
    res.json(result);
  });
  api.delete("/blocks", auth.requireAdmin, async (req, res) => {
    const result = await blocks.remove(
      req.body?.domain,
      req.body?.rule,
      req.user,
    );
    audit(req, "rule.remove");
    res.json(result);
  });
  api.get("/audit", auth.requireAdmin, (_req, res) =>
    res.json({ items: db.audit() }),
  );
  api.use((_req, _res, next) =>
    next(new HttpError(404, "Rota não encontrada.")),
  );
  app.use((error, _req, res, _next) => {
    const status =
      error.status ??
      (String(error.code).startsWith("ERR_SQLITE_CONSTRAINT") ? 409 : 500);
    let message = status === 500 ? "Ocorreu um erro interno." : error.message;
    if (String(error.message).includes("UNIQUE constraint failed")) {
      message = "Este login já está em uso.";
      res.status(409).json({ error: message });
      return;
    }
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
