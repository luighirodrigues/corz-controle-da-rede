import { HttpError } from "../errors.mjs";
import {
  parsePositiveId,
  resolveRouterScope,
} from "../companies/scope.mjs";
import {
  NAT_OPERATION_TYPES,
  REMOVAL_OPERATION_TYPES,
  buildConfirmedResult,
  buildInterruptedBeforeSendResult,
  canonicalJsonEqual,
  ipInAnyCidr,
  mapSanitizedError,
  normalizeWanComparable,
  parseIpAddress,
  sanitizePreviousDmzState,
  sanitizeRemovedRuleSnapshot,
  sanitizeRouterLanNetworks,
  sanitizeRouterWanTargets,
  serializeOperation,
  validateOperationPayload,
  validatePagination,
  validateResolutionInput,
} from "./operation-validation.mjs";

const DEFAULT_OPERATION_TIMEOUT_MS = 15000;
const REMOVAL_ACTIONS = ["port_forward_remove", "dmz_remove"];
// Schema-scoped 2-int4 advisory-lock namespaces (disjoint from 1-arg hashtext locks):
// RESERVE serializes short Phase 1 checks; LIVE guards operation lifetime in PG.
const ROUTER_OPERATION_RESERVE_LOCK_PREFIX = "corz:router-op:reserve:";
const ROUTER_OPERATION_LIVE_LOCK_PREFIX = "corz:router-op:live:";
// Limites da sessão PostgreSQL que segura o lock LIVE. O lock é de sessão: se o processo
// travar com a sessão aberta, ou a conexão ficar meio aberta (o PostgreSQL só percebe pelo
// keepalive do TCP, horas depois), a sessão "zumbi" seguraria o lock e a operação ficaria
// `running` para sempre, inclusive depois de reiniciar o painel. Com estes limites o
// próprio PostgreSQL encerra a sessão parada, o lock cai e a reconciliação periódica
// resolve a operação. Parâmetro inexistente na versão do servidor é ignorado
// (idle_session_timeout só existe a partir do PostgreSQL 14).
const LIVE_SESSION_LIMITS = Object.freeze([
  "idle_session_timeout",
  "idle_in_transaction_session_timeout",
  "statement_timeout",
]);
const MIN_LIVE_SESSION_TIMEOUT_MS = 60000;

async function resolveScopeWithHooks(
  executor,
  {
    authorizeRouter,
    authorizeCompany,
    user,
    companyId,
    routerId,
    requiredRoles,
    companyLock = null,
    routerLock = null,
    allowInactiveAdmin = true,
    requireActiveRouter = false,
  },
) {
  if (typeof authorizeRouter === "function") {
    return authorizeRouter(executor, {
      user,
      companyId,
      routerId,
      requiredRoles,
      companyLock,
      routerLock,
      allowInactiveAdmin,
      requireActiveRouter,
    });
  }
  if (typeof authorizeCompany === "function") {
    const scope = await authorizeCompany(executor, {
      user,
      companyId,
      requiredRoles,
      lock: companyLock,
      allowInactiveAdmin,
    });
    const parsedRouterId = parsePositiveId(routerId, "Equipamento não encontrado.");
    const lockSql =
      routerLock === "update"
        ? " FOR UPDATE"
        : routerLock === "share"
          ? " FOR SHARE"
          : routerLock === "no_key_update"
            ? " FOR NO KEY UPDATE"
            : "";
    const {
      rows: [router],
    } = await executor.query(
      `SELECT * FROM routers WHERE company_id=$1 AND id=$2${lockSql}`,
      [scope.company.id, parsedRouterId],
    );
    if (!router) throw new HttpError(404, "Equipamento não encontrado.");
    if (requireActiveRouter && !router.active) {
      throw new HttpError(409, "Equipamento desativado.");
    }
    return { ...scope, router };
  }
  return resolveRouterScope(executor, {
    user,
    companyId,
    routerId,
    requiredRoles,
    companyLock,
    routerLock,
    allowInactiveAdmin,
    requireActiveRouter,
  });
}

function resolvePublishedActions(routerService, router) {
  if (typeof routerService?.actionsFor === "function") {
    const actions = routerService.actionsFor(router);
    return Array.isArray(actions) ? actions : [];
  }
  return Array.isArray(router.available_actions) ? router.available_actions : [];
}

function resolveNatContext(router, type, parameters) {
  if (type === "conntrack_clear") {
    return { effectiveWan: null, lanNetworks: [], wanTargets: [] };
  }
  const lanNetworks = sanitizeRouterLanNetworks(router.lan_networks);
  if (lanNetworks.length === 0) {
    throw new HttpError(
      409,
      "Configure as redes LAN autorizadas antes de executar ações de NAT.",
    );
  }
  const wanTargets = sanitizeRouterWanTargets(router.wan_targets);
  if (wanTargets.length === 0) {
    throw new HttpError(
      409,
      "Configure os alvos WAN autorizados antes de executar ações de NAT.",
    );
  }
  if (!ipInAnyCidr(parameters.internalIp, lanNetworks)) {
    throw new HttpError(400, "IP interno fora das redes LAN autorizadas.");
  }
  let effectiveWan;
  if (parameters.wan !== undefined) {
    const comparableWan = normalizeWanComparable(parameters.wan);
    if (!comparableWan || !wanTargets.includes(comparableWan)) {
      throw new HttpError(400, "Alvo WAN não autorizado para este equipamento.");
    }
    effectiveWan = comparableWan;
  } else if (wanTargets.length === 1) {
    effectiveWan = wanTargets[0];
  } else {
    throw new HttpError(400, "Selecione a WAN de destino para a operação.");
  }
  return { effectiveWan, lanNetworks, wanTargets };
}

function selectDmzEntry(rawDmz, effectiveWan) {
  if (Array.isArray(rawDmz)) {
    const match = rawDmz.find((entry) => {
      if (!entry || typeof entry !== "object") return false;
      const entryWan = normalizeWanComparable(entry.wan);
      return !entryWan || !effectiveWan || entryWan === effectiveWan;
    });
    return match ?? null;
  }
  return rawDmz && typeof rawDmz === "object" ? rawDmz : null;
}

const WILDCARD_PROTOCOLS = new Set(["all", "any", "both", "tcp/udp", "tcp+udp"]);

function validateReadStateAgainstRequest({
  state,
  type,
  parameters,
  effectiveWan,
  lanNetworks,
  wanTargets,
}) {
  if (!NAT_OPERATION_TYPES.has(type)) {
    return { previousState: null };
  }
  if (!state || typeof state !== "object") {
    return { failure: mapSanitizedError({ code: "TOPOLOGY_MISMATCH" }) };
  }
  if (!Array.isArray(state.lanNetworks)) {
    return { failure: mapSanitizedError({ code: "TOPOLOGY_MISMATCH" }) };
  }
  const reportedLans = sanitizeRouterLanNetworks(state.lanNetworks);
  if (
    reportedLans.length === 0 ||
    !ipInAnyCidr(parameters.internalIp, reportedLans) ||
    !lanNetworks.every((cidr) => reportedLans.includes(cidr))
  ) {
    return { failure: mapSanitizedError({ code: "TOPOLOGY_MISMATCH" }) };
  }

  if (!Array.isArray(state.wanTargets)) {
    return { failure: mapSanitizedError({ code: "TOPOLOGY_MISMATCH" }) };
  }
  const reportedWans = sanitizeRouterWanTargets(state.wanTargets);
  if (
    reportedWans.length === 0 ||
    !reportedWans.includes(effectiveWan) ||
    !wanTargets.every((wan) => reportedWans.includes(wan))
  ) {
    return { failure: mapSanitizedError({ code: "TOPOLOGY_MISMATCH" }) };
  }

  if (REMOVAL_OPERATION_TYPES.has(type)) {
    // A regra exata do painel tem de existir agora; o retrato do que será removido
    // vai para previous_state. Sem ele, nada é enviado.
    const snapshot = sanitizeRemovedRuleSnapshot(type, state.removal?.snapshot);
    if (!snapshot || !removalSnapshotMatches(type, snapshot, parameters, effectiveWan)) {
      return { failure: mapSanitizedError({ code: "RULE_NOT_FOUND" }) };
    }
    return { previousState: snapshot };
  }

  if (type === "port_forward") {
    if (!Array.isArray(state.portForwards)) {
      return { failure: mapSanitizedError({ code: "PRECONDITION_FAILED" }) };
    }
    const dmzForWan = selectDmzEntry(state.dmz, effectiveWan);
    if (
      state.portForwardPrecedenceVerified === false ||
      state.dmzPrecedence === "dmz_first" ||
      dmzForWan?.blocksPortForwards === true
    ) {
      return { failure: mapSanitizedError({ code: "RULE_CONFLICT" }) };
    }
    const hasConflict = state.portForwards.some((rule) => {
      if (!rule || typeof rule !== "object") return true;
      if (rule.enabled === false) return false;
      const ruleWan = normalizeWanComparable(rule.wan);
      const sameWan = !ruleWan || !effectiveWan || ruleWan === effectiveWan;
      if (!sameWan) return false;
      if (rule.conflict === true) return true;

      const proto = String(rule.protocol ?? "").trim().toLowerCase();
      const protoMatches =
        proto === parameters.protocol ||
        WILDCARD_PROTOCOLS.has(proto) ||
        proto === "" ||
        proto === "*" ||
        proto === "unknown";
      if (!protoMatches) return false;

      if (rule.allPorts === true) return true;
      const extPort = Number(rule.externalPort);
      const rangeStart = Number(rule.externalPortStart);
      const rangeEnd = Number(rule.externalPortEnd);
      return (
        extPort === parameters.externalPort ||
        (Number.isInteger(rangeStart) &&
          Number.isInteger(rangeEnd) &&
          parameters.externalPort >= rangeStart &&
          parameters.externalPort <= rangeEnd)
      );
    });
    if (hasConflict) {
      return { failure: mapSanitizedError({ code: "RULE_CONFLICT" }) };
    }
    return { previousState: null };
  }

  // type === "dmz"
  if (state.dmz === undefined || state.dmz === null || typeof state.dmz !== "object") {
    return { failure: mapSanitizedError({ code: "PRECONDITION_FAILED" }) };
  }
  const dmz = selectDmzEntry(state.dmz, effectiveWan);
  if (dmz) {
    const dmzWan = normalizeWanComparable(dmz.wan);
    const sameWan = !dmzWan || !effectiveWan || dmzWan === effectiveWan;
    const existingIp =
      typeof dmz.internalIp === "string"
        ? parseIpAddress(dmz.internalIp)?.normalized ?? dmz.internalIp.trim()
        : null;
    if (
      dmz.conflict === true ||
      (dmz.enabled &&
        sameWan &&
        (!existingIp || existingIp !== parameters.internalIp) &&
        dmz.allowOverwrite !== true)
    ) {
      return { failure: mapSanitizedError({ code: "DMZ_CONFLICT" }) };
    }
  }
  return {
    previousState: sanitizePreviousDmzState(dmz, effectiveWan),
  };
}

function removalSnapshotMatches(type, snapshot, parameters, effectiveWan) {
  if (snapshot.wan !== effectiveWan || snapshot.internalIp !== parameters.internalIp) {
    return false;
  }
  if (type === "port_forward_remove") {
    return (
      snapshot.protocol === parameters.protocol &&
      snapshot.externalPort === parameters.externalPort &&
      snapshot.internalPort === parameters.internalPort
    );
  }
  return true;
}

function buildExecutionParameters(type, parameters, effectiveWan) {
  if (type === "conntrack_clear") return {};
  return {
    ...parameters,
    ...(effectiveWan ? { wan: effectiveWan } : {}),
  };
}

async function runWithSession(db, callback) {
  if (typeof db.withSession === "function") {
    return db.withSession(callback);
  }
  if (typeof db.pool?.connect === "function") {
    const client = await db.pool.connect();
    let broken = false;
    const onError = () => {
      broken = true;
    };
    client.on("error", onError);
    const session = {
      query: (text, params) => client.query(text, params),
      transaction: async (txCallback) => {
        await client.query("BEGIN");
        try {
          const result = await txCallback(client);
          await client.query("COMMIT");
          return result;
        } catch (error) {
          try {
            await client.query("ROLLBACK");
          } catch {
            broken = true;
          }
          throw error;
        }
      },
      destroy: () => {
        broken = true;
      },
    };
    try {
      return await callback(session);
    } finally {
      client.off("error", onError);
      client.release(broken);
    }
  }
  throw new Error("Interface PostgreSQL inválida para sessões de operações.");
}

async function tryAcquireRouterLiveLock(executor, session, routerId) {
  try {
    const {
      rows: [row],
    } = await executor.query(
      "SELECT pg_try_advisory_lock(hashtext($1 || current_schema()), $2) AS acquired",
      [ROUTER_OPERATION_LIVE_LOCK_PREFIX, routerId],
    );
    return Boolean(row?.acquired);
  } catch (error) {
    session.destroy();
    throw error;
  }
}

async function limitLiveLockSession(executor, session, limitMs) {
  try {
    await executor.query(
      "SELECT set_config(name, $1, false) FROM pg_settings WHERE name = ANY($2::text[])",
      [String(limitMs), LIVE_SESSION_LIMITS],
    );
  } catch (error) {
    session.destroy();
    throw error;
  }
}

async function releaseRouterLiveLock(session, routerId) {
  try {
    const {
      rows: [row],
    } = await session.query(
      "SELECT pg_advisory_unlock(hashtext($1 || current_schema()), $2) AS unlocked",
      [ROUTER_OPERATION_LIVE_LOCK_PREFIX, routerId],
    );
    if (!row?.unlocked) {
      session.destroy();
      return;
    }
    // A conexão volta ao pool sem os limites da operação.
    await session.query(
      "SELECT set_config(name, reset_val, false) FROM pg_settings WHERE name = ANY($1::text[])",
      [LIVE_SESSION_LIMITS],
    );
  } catch {
    session.destroy();
  }
}

async function closeTargetSafely(target) {
  if (typeof target?.close === "function") {
    try {
      await target.close();
    } catch {}
  }
}

function makeAbortError(message = "Operação cancelada por tempo limite.") {
  return Object.assign(new Error(message), {
    name: "AbortError",
    code: "TIMEOUT",
    preSend: true,
  });
}

export function createRouterOperations({
  db,
  routerService,
  authorizeCompany,
  authorizeRouter,
  operationTimeoutMs = DEFAULT_OPERATION_TIMEOUT_MS,
  liveSessionTimeoutMs = null,
} = {}) {
  if (!db || typeof db.query !== "function" || typeof db.transaction !== "function") {
    throw new Error("Interface PostgreSQL inválida para operações.");
  }

  const timeoutMs =
    Number.isInteger(operationTimeoutMs) && operationTimeoutMs > 0
      ? operationTimeoutMs
      : DEFAULT_OPERATION_TIMEOUT_MS;
  // Folga larga sobre o tempo máximo de uma operação: a sessão dona do lock só fica
  // parada enquanto o painel conversa com o equipamento (limitado por timeoutMs).
  const liveSessionLimitMs =
    Number.isInteger(liveSessionTimeoutMs) && liveSessionTimeoutMs > 0
      ? liveSessionTimeoutMs
      : Math.max(MIN_LIVE_SESSION_TIMEOUT_MS, timeoutMs * 8);

  const scopeArgs = { authorizeCompany, authorizeRouter };

  async function evaluateExecutionPreconditions(
    tx,
    { user, companyId, routerId, lockedOp },
  ) {
    let recheckScope = null;
    try {
      recheckScope = await resolveScopeWithHooks(tx, {
        ...scopeArgs,
        user,
        companyId,
        routerId,
        requiredRoles: ["admin", "operator"],
        companyLock: null,
        routerLock: null,
        allowInactiveAdmin: false,
        requireActiveRouter: true,
      });
    } catch {
      recheckScope = null;
    }

    const router = recheckScope?.router ?? null;
    const publishedNow = router
      ? resolvePublishedActions(routerService, router)
      : [];
    let natNow = null;
    if (router) {
      try {
        natNow = resolveNatContext(router, lockedOp.type, lockedOp.parameters);
      } catch {
        natNow = null;
      }
    }

    if (
      !router ||
      router.config_version !== lockedOp.config_version ||
      router.connection_status !== "valid" ||
      router.connection_tested_version !== lockedOp.config_version ||
      !publishedNow.includes(lockedOp.type) ||
      !natNow
    ) {
      return { ok: false, errorCode: "PRECONDITION_FAILED" };
    }
    if (typeof routerService?.openTarget !== "function") {
      return {
        ok: false,
        errorCode: "UNSUPPORTED_VERSION",
        fallbackCode: "unsupported_version",
      };
    }
    return { ok: true, router, natNow };
  }

  async function list({ user, companyId, routerId, limit, offset } = {}) {
    const page = validatePagination({ limit, offset });
    const scope = await resolveScopeWithHooks(db, {
      ...scopeArgs,
      user,
      companyId,
      routerId,
      requiredRoles: ["admin", "operator", "viewer"],
      allowInactiveAdmin: true,
      requireActiveRouter: false,
    });
    const {
      rows: [countRow],
    } = await db.query(
      "SELECT COUNT(*)::int AS total FROM router_operations WHERE company_id=$1 AND router_id=$2",
      [scope.company.id, scope.router.id],
    );
    const { rows } = await db.query(
      `SELECT *
       FROM router_operations
       WHERE company_id=$1 AND router_id=$2
       ORDER BY created_at DESC, id DESC
       LIMIT $3 OFFSET $4`,
      [scope.company.id, scope.router.id, page.limit, page.offset],
    );
    return {
      items: rows.map(serializeOperation),
      total: countRow.total,
      limit: page.limit,
      offset: page.offset,
    };
  }

  // Leitura das regras criadas pelo painel, em tempo real, sem criar operação e sem
  // escrever no equipamento. Equipamento sem suporte responde "indisponível" sem erro.
  async function listManagedRules({ user, companyId, routerId, signal } = {}) {
    const scope = await resolveScopeWithHooks(db, {
      ...scopeArgs,
      user,
      companyId,
      routerId,
      requiredRoles: ["admin", "operator", "viewer"],
      allowInactiveAdmin: true,
      requireActiveRouter: false,
    });
    const unavailable = {
      available: false,
      portForwards: [],
      dmz: [],
      divergent: 0,
      readAt: null,
    };
    const { router } = scope;
    if (!scope.company?.active || !router.active) return unavailable;
    const published = resolvePublishedActions(routerService, router);
    const wanTargets = sanitizeRouterWanTargets(router.wan_targets);
    if (
      !REMOVAL_ACTIONS.some((action) => published.includes(action)) ||
      wanTargets.length === 0 ||
      typeof routerService?.openTarget !== "function"
    ) {
      return unavailable;
    }

    const controller = new AbortController();
    const onExternalAbort = () => controller.abort();
    if (signal?.aborted) controller.abort();
    else signal?.addEventListener("abort", onExternalAbort, { once: true });
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    timer.unref?.();

    let target = null;
    try {
      target = await routerService.openTarget(router, { signal: controller.signal });
      if (!target || typeof target.listManagedRules !== "function") {
        throw Object.assign(new Error("Leitura indisponível."), {
          code: "UNSUPPORTED_VERSION",
        });
      }
      const rules = await target.listManagedRules(
        { wanTargets },
        { signal: controller.signal },
      );
      return {
        available: true,
        portForwards: Array.isArray(rules?.portForwards) ? rules.portForwards : [],
        dmz: Array.isArray(rules?.dmz) ? rules.dmz : [],
        divergent: Number.isInteger(rules?.divergent) && rules.divergent > 0 ? rules.divergent : 0,
        readAt: new Date().toISOString(),
      };
    } catch (error) {
      const sanitized = mapSanitizedError(
        controller.signal.aborted ? { name: "AbortError", code: "TIMEOUT" } : error,
        "connection_error",
      );
      throw new HttpError(sanitized.code === "timeout" ? 504 : 502, sanitized.message);
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onExternalAbort);
      await closeTargetSafely(target);
    }
  }

  async function execute({ user, companyId, routerId, body, onAudit, requireStrong } = {}) {
    // Pre-check scope and role BEFORE requireStrong so out-of-scope returns 404
    // and non-operators return 403 authorization error instead of reauth prompt.
    const preScope = await resolveScopeWithHooks(db, {
      ...scopeArgs,
      user,
      companyId,
      routerId,
      requiredRoles: ["admin", "operator", "viewer"],
      allowInactiveAdmin: true,
      requireActiveRouter: false,
    });
    if (!["admin", "operator"].includes(preScope.role)) {
      throw new HttpError(403, "Acesso não autorizado.");
    }
    if (typeof requireStrong === "function") {
      await requireStrong();
    }

    return runWithSession(db, async (session) => {
      let liveLockRouterId = null;

      try {
        // Phase 1: Hold session advisory lock + serialize reservation via short xact lock,
        // check idempotency BEFORE mutable checks, and commit running row atomically.
        const reservation = await session.transaction(async (tx) => {
          await tx.query(
            "SELECT pg_advisory_xact_lock(hashtext($1 || current_schema()), $2)",
            [ROUTER_OPERATION_RESERVE_LOCK_PREFIX, preScope.router.id],
          );

          const scope = await resolveScopeWithHooks(tx, {
            ...scopeArgs,
            user,
            companyId,
            routerId,
            requiredRoles: ["admin", "operator", "viewer"],
            companyLock: "share",
            routerLock: "update",
            allowInactiveAdmin: true,
            requireActiveRouter: false,
          });

          if (!["admin", "operator"].includes(scope.role)) {
            throw new HttpError(403, "Acesso não autorizado.");
          }

          const normalized = validateOperationPayload(body);

          const {
            rows: [existing],
          } = await tx.query(
            `SELECT * FROM router_operations
             WHERE company_id=$1 AND router_id=$2 AND idempotency_key=$3`,
            [scope.company.id, scope.router.id, normalized.idempotencyKey],
          );
          if (existing) {
            if (
              existing.type !== normalized.type ||
              !canonicalJsonEqual(existing.parameters, normalized.parameters)
            ) {
              throw new HttpError(
                409,
                "Chave de idempotência já utilizada com parâmetros diferentes.",
              );
            }
            return { existing: serializeOperation(existing) };
          }

          const acquired = await tryAcquireRouterLiveLock(tx, session, scope.router.id);
          if (!acquired) {
            throw new HttpError(
              409,
              "Já existe uma operação em execução para este equipamento.",
            );
          }
          liveLockRouterId = scope.router.id;
          await limitLiveLockSession(tx, session, liveSessionLimitMs);

          if (!scope.company.active) {
            throw new HttpError(409, "Empresa desativada.");
          }
          if (!scope.router.active) {
            throw new HttpError(409, "Equipamento desativado.");
          }
          if (
            scope.router.connection_status !== "valid" ||
            scope.router.connection_tested_version !== scope.router.config_version
          ) {
            throw new HttpError(
              409,
              "O equipamento precisa de um teste de conexão válido na configuração atual antes de executar ações.",
            );
          }

          const publishedActions = resolvePublishedActions(routerService, scope.router);
          if (!publishedActions.includes(normalized.type)) {
            throw new HttpError(409, "Ação não disponível para este equipamento.");
          }

          const nat = resolveNatContext(
            scope.router,
            normalized.type,
            normalized.parameters,
          );

          const {
            rows: [blocking],
          } = await tx.query(
            `SELECT id, status FROM router_operations
             WHERE router_id=$1
               AND (status = 'running' OR (status = 'inconclusive' AND resolved_at IS NULL))
             LIMIT 1`,
            [scope.router.id],
          );
          if (blocking) {
            throw new HttpError(
              409,
              blocking.status === "running"
                ? "Já existe uma operação em execução para este equipamento."
                : "Existe uma operação inconclusiva pendente de resolução administrativa.",
            );
          }

          let inserted;
          try {
            const result = await tx.query(
              `INSERT INTO router_operations(
                company_id, router_id, user_id, config_version, type,
                parameters, idempotency_key, status
              ) VALUES($1,$2,$3,$4,$5,$6::jsonb,$7,'running')
              RETURNING *`,
              [
                scope.company.id,
                scope.router.id,
                user.id,
                scope.router.config_version,
                normalized.type,
                JSON.stringify(normalized.parameters),
                normalized.idempotencyKey,
              ],
            );
            inserted = result.rows[0];
          } catch (error) {
            if (error?.code === "23505") {
              throw new HttpError(
                409,
                "Operação concorrente ou pendência ativa bloqueando o equipamento.",
              );
            }
            throw error;
          }

          await onAudit?.(tx, "router.operation.reserved", "running", inserted.id);
          return { reserved: inserted, ...nat };
        });

        if (reservation.existing) {
          return { operation: reservation.existing, created: false };
        }

        const op = reservation.reserved;

        // Phase 2A: Short transaction re-checking preconditions on the same session
        // without holding a DB transaction open during remote network I/O.
        const prepared = await session.transaction(async (tx) => {
          const {
            rows: [lockedOp],
          } = await tx.query(
            "SELECT * FROM router_operations WHERE id=$1 FOR UPDATE",
            [op.id],
          );
          if (!lockedOp || lockedOp.status !== "running") {
            return { done: lockedOp };
          }

          const check = await evaluateExecutionPreconditions(tx, {
            user,
            companyId,
            routerId,
            lockedOp,
          });
          if (!check.ok) {
            const failResult = mapSanitizedError(
              { code: check.errorCode },
              check.fallbackCode ?? "connection_error",
            );
            const {
              rows: [updated],
            } = await tx.query(
              `UPDATE router_operations
               SET status='failed', finished_at=now(), result=$1::jsonb
               WHERE id=$2 AND status='running'
               RETURNING *`,
              [JSON.stringify(failResult), lockedOp.id],
            );
            await onAudit?.(tx, "router.operation.finished", "failed", updated.id);
            return { done: updated };
          }

          return { lockedOp, router: check.router, natNow: check.natNow };
        });

        if (prepared.done) {
          return { operation: serializeOperation(prepared.done), created: true };
        }

        const { lockedOp, router, natNow } = prepared;
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), timeoutMs);
        timer.unref?.();

        let target = null;
        let sent = false;
        let finalStatus = "failed";
        let finalResult = null;
        let previousState = null;

        try {
          target = await routerService.openTarget(router, {
            signal: controller.signal,
            tx: session,
          });
          if (!target || typeof target.execute !== "function") {
            throw Object.assign(new Error("Target indisponível."), {
              code: "UNSUPPORTED_VERSION",
              preSend: true,
            });
          }

          const execParams = buildExecutionParameters(
            lockedOp.type,
            lockedOp.parameters,
            natNow.effectiveWan,
          );

          let readValidation = { previousState: null };
          if (typeof target.readState === "function") {
            const state = await target.readState(
              {
                type: lockedOp.type,
                parameters: execParams,
                wan: natNow.effectiveWan,
                lanNetworks: natNow.lanNetworks,
                wanTargets: natNow.wanTargets,
              },
              { signal: controller.signal },
            );
            readValidation = validateReadStateAgainstRequest({
              state,
              type: lockedOp.type,
              parameters: lockedOp.parameters,
              effectiveWan: natNow.effectiveWan,
              lanNetworks: natNow.lanNetworks,
              wanTargets: natNow.wanTargets,
            });
          } else if (NAT_OPERATION_TYPES.has(lockedOp.type)) {
            readValidation = {
              failure: mapSanitizedError({ code: "TOPOLOGY_MISMATCH" }),
            };
          }

          if (readValidation.failure) {
            finalStatus = "failed";
            finalResult = readValidation.failure;
          } else {
            if (controller.signal.aborted) {
              throw makeAbortError();
            }
            previousState = readValidation.previousState ?? null;

            // Phase 2B: Re-verify actor/scope/router preconditions & persist durable
            // pre-send milestone (dispatched_at & DMZ previous_state) BEFORE target.execute().
            const dispatchGuard = await session.transaction(async (tx) => {
              const {
                rows: [currentOp],
              } = await tx.query(
                "SELECT * FROM router_operations WHERE id=$1 FOR UPDATE",
                [lockedOp.id],
              );
              if (!currentOp || currentOp.status !== "running") {
                return { preconditionFailed: true };
              }
              const check = await evaluateExecutionPreconditions(tx, {
                user,
                companyId,
                routerId,
                lockedOp: currentOp,
              });
              if (!check.ok) {
                return { preconditionFailed: true };
              }
              if (controller.signal.aborted) {
                throw makeAbortError();
              }
              const {
                rows: [milestone],
              } = await tx.query(
                `UPDATE router_operations
                 SET dispatched_at=now(), previous_state=$1::jsonb
                 WHERE id=$2 AND status='running'
                 RETURNING id`,
                [previousState ? JSON.stringify(previousState) : null, lockedOp.id],
              );
              if (!milestone) {
                return { preconditionFailed: true };
              }
              return { ready: true };
            });

            if (dispatchGuard.preconditionFailed) {
              finalStatus = "failed";
              finalResult = mapSanitizedError({ code: "PRECONDITION_FAILED" });
            } else if (controller.signal.aborted) {
              throw makeAbortError();
            } else {
              sent = true;
              const executeResult = await target.execute(
                {
                  type: lockedOp.type,
                  parameters: execParams,
                  wan: natNow.effectiveWan,
                  previousState,
                },
                { signal: controller.signal },
              );

              let verifyResult = null;
              if (typeof target.verify === "function") {
                verifyResult = await target.verify(
                  {
                    type: lockedOp.type,
                    parameters: execParams,
                    wan: natNow.effectiveWan,
                    previousState,
                    executeResult,
                  },
                  { signal: controller.signal },
                );
              }

              if (verifyResult?.verified === true || verifyResult?.confirmed === true) {
                finalStatus = "confirmed";
                const clearedCount =
                  Number.isInteger(executeResult?.clearedCount) &&
                  executeResult.clearedCount >= 0
                    ? executeResult.clearedCount
                    : Number.isInteger(verifyResult?.clearedCount) &&
                        verifyResult.clearedCount >= 0
                      ? verifyResult.clearedCount
                      : undefined;
                finalResult = buildConfirmedResult({
                  type: lockedOp.type,
                  parameters: lockedOp.parameters,
                  wan: natNow.effectiveWan,
                  executeResult: {
                    ...(executeResult && typeof executeResult === "object"
                      ? executeResult
                      : {}),
                    ...(verifyResult && typeof verifyResult === "object"
                      ? verifyResult
                      : {}),
                    ...(clearedCount !== undefined ? { clearedCount } : {}),
                  },
                  previousDmz: REMOVAL_OPERATION_TYPES.has(lockedOp.type) ? null : previousState,
                });
              } else {
                finalStatus = "inconclusive";
                finalResult = {
                  ok: false,
                  code: "verification_failed",
                  message:
                    "Alteração enviada, mas a verificação positiva não confirmou o estado esperado.",
                };
              }
            }
          }
        } catch (error) {
          if (!sent || error?.preSend === true) {
            finalStatus = "failed";
            finalResult = mapSanitizedError(error, "connection_error");
          } else {
            finalStatus = "inconclusive";
            const isTimeout =
              error?.name === "AbortError" ||
              controller.signal.aborted ||
              error?.code === "ETIMEDOUT" ||
              error?.code === "TIMEOUT";
            finalResult = mapSanitizedError(
              error,
              isTimeout ? "post_send_timeout" : "post_send_error",
            );
          }
        } finally {
          clearTimeout(timer);
          await closeTargetSafely(target);
        }

        // Phase 2C: Short transaction committing final outcome and audit entry.
        let finalized;
        try {
          finalized = await session.transaction(async (tx) => {
            const {
              rows: [updated],
            } = await tx.query(
              `UPDATE router_operations
               SET status=$1, finished_at=now(), result=$2::jsonb, previous_state=$3::jsonb
               WHERE id=$4 AND status='running'
               RETURNING *`,
              [
                finalStatus,
                JSON.stringify(finalResult),
                previousState ? JSON.stringify(previousState) : null,
                lockedOp.id,
              ],
            );
            if (!updated) {
              const {
                rows: [current],
              } = await tx.query("SELECT * FROM router_operations WHERE id=$1", [
                lockedOp.id,
              ]);
              return current;
            }
            await onAudit?.(tx, "router.operation.finished", finalStatus, updated.id);
            return updated;
          });
        } catch (dbError) {
          session.destroy();
          throw dbError;
        }

        return { operation: serializeOperation(finalized), created: true };
      } finally {
        if (liveLockRouterId !== null) {
          await releaseRouterLiveLock(session, liveLockRouterId);
        }
      }
    });
  }

  async function resolve({
    user,
    companyId = null,
    routerId = null,
    operationId,
    body,
    onAudit,
    requireAdmin,
    requireStrong,
  } = {}) {
    if (companyId !== null || routerId !== null) {
      await resolveScopeWithHooks(db, {
        ...scopeArgs,
        user,
        companyId,
        routerId,
        requiredRoles: ["admin", "operator", "viewer"],
        allowInactiveAdmin: true,
        requireActiveRouter: false,
      });
    }
    if (!user) throw new HttpError(401, "Entre para continuar.");
    const {
      rows: [dbUser],
    } = await db.query("SELECT role, status FROM users WHERE id=$1", [user.id]);
    if (!dbUser || dbUser.status !== "active") {
      throw new HttpError(401, "Entre novamente para continuar.");
    }
    if (dbUser.role !== "admin" || user.role !== "admin") {
      throw new HttpError(403, "Acesso não autorizado.");
    }
    if (typeof requireAdmin === "function") {
      await requireAdmin();
    }

    const opId = parsePositiveId(operationId, "Operação não encontrada.");
    const parsedCompanyId =
      companyId !== null ? parsePositiveId(companyId, "Empresa não encontrada.") : null;
    const parsedRouterId =
      routerId !== null ? parsePositiveId(routerId, "Equipamento não encontrado.") : null;

    const {
      rows: [existingOp],
    } = await db.query(
      "SELECT id, company_id, router_id FROM router_operations WHERE id=$1",
      [opId],
    );
    if (
      !existingOp ||
      (parsedCompanyId !== null && existingOp.company_id !== parsedCompanyId) ||
      (parsedRouterId !== null && existingOp.router_id !== parsedRouterId)
    ) {
      throw new HttpError(404, "Operação não encontrada.");
    }

    if (typeof requireStrong === "function") {
      await requireStrong();
    }

    const { reason } = validateResolutionInput(body);

    const updated = await db.transaction(async (tx) => {
      if (parsedCompanyId !== null || parsedRouterId !== null) {
        await resolveScopeWithHooks(tx, {
          ...scopeArgs,
          user,
          companyId: parsedCompanyId,
          routerId: parsedRouterId,
          requiredRoles: ["admin"],
          companyLock: "share",
          routerLock: "share",
          allowInactiveAdmin: true,
        });
      }
      const {
        rows: [txUser],
      } = await tx.query("SELECT role, status FROM users WHERE id=$1", [user.id]);
      if (!txUser || txUser.status !== "active") {
        throw new HttpError(401, "Entre novamente para continuar.");
      }
      if (txUser.role !== "admin") {
        throw new HttpError(403, "Acesso não autorizado.");
      }

      const {
        rows: [op],
      } = await tx.query(
        "SELECT * FROM router_operations WHERE id=$1 FOR UPDATE",
        [opId],
      );
      if (
        !op ||
        (parsedCompanyId !== null && op.company_id !== parsedCompanyId) ||
        (parsedRouterId !== null && op.router_id !== parsedRouterId)
      ) {
        throw new HttpError(404, "Operação não encontrada.");
      }
      if (op.status !== "inconclusive") {
        throw new HttpError(
          409,
          "Somente operações inconclusivas podem ser resolvidas.",
        );
      }
      if (op.resolved_at !== null) {
        throw new HttpError(409, "Esta operação já foi resolvida.");
      }
      const {
        rows: [saved],
      } = await tx.query(
        `UPDATE router_operations
         SET resolved_at=now(), resolved_by=$1, resolution_reason=$2
         WHERE id=$3
         RETURNING *`,
        [user.id, reason, op.id],
      );
      await onAudit?.(tx, "router.operation.resolved", "success", saved.id);
      return saved;
    });

    return serializeOperation(updated);
  }

  async function beforeRouterUpdate({ tx, companyId, routerId } = {}) {
    if (!tx || typeof tx.query !== "function") {
      throw new Error("Transação inválida para verificação de operação ativa.");
    }
    const parsedCompanyId = parsePositiveId(companyId, "Empresa não encontrada.");
    const parsedRouterId = parsePositiveId(routerId, "Equipamento não encontrado.");
    const {
      rows: [active],
    } = await tx.query(
      `SELECT id FROM router_operations
       WHERE company_id=$1 AND router_id=$2 AND status='running'
       LIMIT 1`,
      [parsedCompanyId, parsedRouterId],
    );
    if (active) {
      throw new HttpError(
        409,
        "Não é possível alterar o equipamento enquanto há uma operação em execução.",
      );
    }
  }

  // Roda na inicialização e periodicamente com o painel no ar. Execuções sobrepostas
  // (intervalo + chamada manual) compartilham a mesma rodada; depois de close() não
  // começa outra.
  let reconcileInFlight = null;
  let closed = false;
  function reconcileInterrupted() {
    if (closed) {
      return Promise.resolve({ checked: 0, confirmed: 0, failed: 0, inconclusive: 0 });
    }
    if (!reconcileInFlight) {
      reconcileInFlight = runReconcile().finally(() => {
        reconcileInFlight = null;
      });
    }
    return reconcileInFlight;
  }

  async function close() {
    closed = true;
    try {
      await reconcileInFlight;
    } catch {}
  }

  async function runReconcile() {
    const summary = { checked: 0, confirmed: 0, failed: 0, inconclusive: 0 };
    const seenIds = new Set();

    while (true) {
      const skipIds = [...seenIds];
      const outcome = await runWithSession(db, async (session) => {
        let lockedRouterId = null;
        try {
          const claimed = await session.transaction(async (tx) => {
            const {
              rows: [op],
            } = await tx.query(
              `SELECT * FROM router_operations
               WHERE status = 'running'
                 AND NOT (id = ANY($1::int[]))
               ORDER BY id ASC
               FOR UPDATE SKIP LOCKED
               LIMIT 1`,
              [skipIds],
            );
            if (!op) return null;

            const acquired = await tryAcquireRouterLiveLock(tx, session, op.router_id);
            if (!acquired) {
              return { liveSkippedId: op.id };
            }
            lockedRouterId = op.router_id;
            await limitLiveLockSession(tx, session, liveSessionLimitMs);

            let router = null;
            if (
              op.dispatched_at &&
              NAT_OPERATION_TYPES.has(op.type) &&
              typeof routerService?.openTarget === "function"
            ) {
              const {
                rows: [row],
              } = await tx.query(
                `SELECT r.*, c.active AS company_active
                 FROM routers r
                 JOIN companies c ON c.id = r.company_id
                 WHERE r.company_id=$1 AND r.id=$2`,
                [op.company_id, op.router_id],
              );
              router = row ?? null;
            }

            return { op, router };
          });

          if (!claimed) return { done: true };
          if (claimed.liveSkippedId) {
            seenIds.add(claimed.liveSkippedId);
            return { done: false };
          }

          const { op, router } = claimed;
          seenIds.add(op.id);

          let finalStatus = "inconclusive";
          let finalResult = {
            ok: false,
            code: "interrupted",
            message:
              "Operação interrompida antes da confirmação; resolução administrativa necessária.",
            reconciled: true,
          };

          // dispatched_at é gravado (e confirmado no banco) ANTES de qualquer escrita no
          // equipamento: NULL prova que nada foi enviado. Uma órfã sem o marco não deixou
          // rastro no roteador, então não há o que conferir nem motivo para bloquear o
          // equipamento até uma resolução de administrador: termina como falha, para todos
          // os tipos (inclusive port_forward_remove e dmz_remove).
          if (!op.dispatched_at) {
            finalStatus = "failed";
            finalResult = buildInterruptedBeforeSendResult();
          }

          // Never treat current conntrack state as ex-post proof, never re-send execute(),
          // and never auto-confirm without durable dispatched_at or matching config_version.
          if (
            op.dispatched_at &&
            NAT_OPERATION_TYPES.has(op.type) &&
            router &&
            router.company_active &&
            router.active &&
            router.config_version === op.config_version &&
            router.connection_status === "valid" &&
            router.connection_tested_version === op.config_version &&
            typeof routerService?.openTarget === "function"
          ) {
            let nat = null;
            try {
              nat = resolveNatContext(router, op.type, op.parameters);
            } catch {
              nat = null;
            }
            if (nat) {
              const controller = new AbortController();
              const timer = setTimeout(() => controller.abort(), timeoutMs);
              timer.unref?.();
              let target = null;
              try {
                target = await routerService.openTarget(router, {
                  signal: controller.signal,
                  tx: session,
                });
                if (typeof target?.verify === "function") {
                  const execParams = buildExecutionParameters(
                    op.type,
                    op.parameters,
                    nat.effectiveWan,
                  );
                  const verifyResult = await target.verify(
                    {
                      type: op.type,
                      parameters: execParams,
                      wan: nat.effectiveWan,
                      previousState: op.previous_state ?? null,
                      reconcile: true,
                    },
                    { signal: controller.signal },
                  );
                  if (verifyResult?.verified === true || verifyResult?.confirmed === true) {
                    finalStatus = "confirmed";
                    finalResult = buildConfirmedResult({
                      type: op.type,
                      parameters: op.parameters,
                      wan: nat.effectiveWan,
                      executeResult: verifyResult,
                      previousDmz: REMOVAL_OPERATION_TYPES.has(op.type)
                        ? null
                        : op.previous_state ?? null,
                      reconciled: true,
                    });
                  }
                }
              } catch {
                // Keep fail-closed inconclusive on read/verify failure.
              } finally {
                clearTimeout(timer);
                await closeTargetSafely(target);
              }
            }
          }

          const saved = await session.transaction(async (tx) => {
            const {
              rows: [row],
            } = await tx.query(
              `UPDATE router_operations
               SET status=$1, finished_at=now(), result=$2::jsonb
               WHERE id=$3 AND status='running'
               RETURNING status`,
              [finalStatus, JSON.stringify(finalResult), op.id],
            );
            return row ?? null;
          });

          if (saved) {
            summary.checked++;
            if (saved.status === "confirmed") summary.confirmed++;
            else if (saved.status === "failed") summary.failed++;
            else summary.inconclusive++;
          }

          return { done: false };
        } finally {
          if (lockedRouterId !== null) {
            await releaseRouterLiveLock(session, lockedRouterId);
          }
        }
      });

      if (outcome.done) break;
    }

    return summary;
  }

  return {
    list,
    listManagedRules,
    execute,
    resolve,
    beforeRouterUpdate,
    reconcileInterrupted,
    close,
  };
}
