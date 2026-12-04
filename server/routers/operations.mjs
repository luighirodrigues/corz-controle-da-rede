import { HttpError } from "../errors.mjs";
import {
  parsePositiveId,
  resolveCompanyScope,
  resolveRouterScope,
} from "../companies/scope.mjs";
import {
  buildConfirmedResult,
  canonicalJsonEqual,
  ipInAnyCidr,
  mapSanitizedError,
  sanitizePreviousDmzState,
  sanitizeRouterLanNetworks,
  sanitizeRouterWanTargets,
  serializeOperation,
  validateOperationPayload,
  validatePagination,
  validateResolutionInput,
} from "./operation-validation.mjs";

const DEFAULT_OPERATION_TIMEOUT_MS = 15000;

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
    if (!wanTargets.includes(parameters.wan)) {
      throw new HttpError(400, "Alvo WAN não autorizado para este equipamento.");
    }
    effectiveWan = parameters.wan;
  } else if (wanTargets.length === 1) {
    effectiveWan = wanTargets[0];
  } else {
    throw new HttpError(400, "Selecione a WAN de destino para a operação.");
  }
  return { effectiveWan, lanNetworks, wanTargets };
}

function validateReadStateAgainstRequest({
  state,
  type,
  parameters,
  effectiveWan,
  lanNetworks,
  wanTargets,
}) {
  if (!state || typeof state !== "object") return { previousDmz: null };

  if (type === "port_forward" || type === "dmz") {
    if (Array.isArray(state.lanNetworks)) {
      const reportedLans = sanitizeRouterLanNetworks(state.lanNetworks);
      if (
        reportedLans.length === 0 ||
        !ipInAnyCidr(parameters.internalIp, reportedLans) ||
        !lanNetworks.every((cidr) => reportedLans.includes(cidr))
      ) {
        return {
          failure: mapSanitizedError({ code: "TOPOLOGY_MISMATCH" }),
        };
      }
    }
    if (Array.isArray(state.wanTargets)) {
      const reportedWans = sanitizeRouterWanTargets(state.wanTargets);
      if (
        !reportedWans.includes(effectiveWan) ||
        !wanTargets.every((wan) => reportedWans.includes(wan))
      ) {
        return {
          failure: mapSanitizedError({ code: "TOPOLOGY_MISMATCH" }),
        };
      }
    }
  }

  if (type === "port_forward") {
    if (Array.isArray(state.portForwards)) {
      const hasConflict = state.portForwards.some((rule) => {
        if (!rule || typeof rule !== "object") return false;
        const proto = String(rule.protocol ?? "").trim().toLowerCase();
        const extPort = Number(rule.externalPort);
        const ruleWan =
          typeof rule.wan === "string" && rule.wan.trim() ? rule.wan.trim() : null;
        if (proto !== parameters.protocol || extPort !== parameters.externalPort) {
          return false;
        }
        return !ruleWan || !effectiveWan || ruleWan === effectiveWan;
      });
      if (hasConflict) {
        return {
          failure: mapSanitizedError({ code: "RULE_CONFLICT" }),
        };
      }
    }
    return { previousDmz: null };
  }

  if (type === "dmz") {
    const dmz = state.dmz;
    if (dmz && typeof dmz === "object") {
      const dmzWan =
        typeof dmz.wan === "string" && dmz.wan.trim() ? dmz.wan.trim() : null;
      const sameWan = !dmzWan || !effectiveWan || dmzWan === effectiveWan;
      if (
        dmz.conflict === true ||
        (dmz.enabled &&
          sameWan &&
          dmz.internalIp &&
          dmz.internalIp !== parameters.internalIp &&
          dmz.allowOverwrite !== true)
      ) {
        return {
          failure: mapSanitizedError({ code: "DMZ_CONFLICT" }),
        };
      }
    }
    return {
      previousDmz: sanitizePreviousDmzState(dmz, effectiveWan),
    };
  }

  return { previousDmz: null };
}

function buildExecutionParameters(type, parameters, effectiveWan) {
  if (type === "conntrack_clear") return {};
  return {
    ...parameters,
    ...(effectiveWan ? { wan: effectiveWan } : {}),
  };
}

export function createRouterOperations({
  db,
  routerService,
  authorizeCompany,
  authorizeRouter,
  operationTimeoutMs = DEFAULT_OPERATION_TIMEOUT_MS,
} = {}) {
  if (!db || typeof db.query !== "function" || typeof db.transaction !== "function") {
    throw new Error("Interface PostgreSQL inválida para operações.");
  }

  const timeoutMs =
    Number.isInteger(operationTimeoutMs) && operationTimeoutMs > 0
      ? operationTimeoutMs
      : DEFAULT_OPERATION_TIMEOUT_MS;

  const scopeArgs = { authorizeCompany, authorizeRouter };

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

  async function execute({ user, companyId, routerId, body, onAudit } = {}) {
    // Phase 1: Authorize, check 404 before 403, validate input, handle idempotency
    // BEFORE mutable checks, then reserve the running row atomically.
    const reservation = await db.transaction(async (tx) => {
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

    // Phase 2: Dedicated bounded-timeout dispatch transaction holding FOR UPDATE
    // on router_operations (never locking routers row during network I/O) so
    // reconcileInterrupted skips live executions and crashed processes roll back cleanly.
    const finalized = await db.transaction(async (tx) => {
      const {
        rows: [lockedOp],
      } = await tx.query(
        "SELECT * FROM router_operations WHERE id=$1 FOR UPDATE",
        [op.id],
      );
      if (!lockedOp || lockedOp.status !== "running") {
        return lockedOp;
      }

      let finalStatus = "failed";
      let finalResult = null;
      let previousDmz = null;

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
        finalStatus = "failed";
        finalResult = mapSanitizedError({ code: "PRECONDITION_FAILED" });
      } else if (typeof routerService?.openTarget !== "function") {
        finalStatus = "failed";
        finalResult = mapSanitizedError(
          { code: "UNSUPPORTED_VERSION" },
          "unsupported_version",
        );
      } else {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), timeoutMs);
        timer.unref?.();
        let target = null;
        let sent = false;

        try {
          target = await routerService.openTarget(router, {
            signal: controller.signal,
          });
          if (!target || typeof target.execute !== "function") {
            throw Object.assign(new Error("Target indisponível."), {
              code: "UNSUPPORTED_VERSION",
            });
          }

          const execParams = buildExecutionParameters(
            lockedOp.type,
            lockedOp.parameters,
            natNow.effectiveWan,
          );

          let readValidation = { previousDmz: null };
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
          }

          if (readValidation.failure) {
            finalStatus = "failed";
            finalResult = readValidation.failure;
          } else {
            previousDmz = readValidation.previousDmz ?? null;
            await tx.query(
              `UPDATE router_operations
               SET dispatched_at=now(), previous_state=$1::jsonb
               WHERE id=$2`,
              [previousDmz ? JSON.stringify(previousDmz) : null, lockedOp.id],
            );

            sent = true;
            const executeResult = await target.execute(
              {
                type: lockedOp.type,
                parameters: execParams,
                wan: natNow.effectiveWan,
                previousState: previousDmz,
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
                  previousState: previousDmz,
                  executeResult,
                },
                { signal: controller.signal },
              );
            }

            if (verifyResult?.verified === true || verifyResult?.confirmed === true) {
              finalStatus = "confirmed";
              finalResult = buildConfirmedResult({
                type: lockedOp.type,
                parameters: lockedOp.parameters,
                wan: natNow.effectiveWan,
                executeResult: verifyResult ?? executeResult,
                previousDmz,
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
          if (typeof target?.close === "function") {
            await target.close().catch(() => {});
          }
        }
      }

      const {
        rows: [updated],
      } = await tx.query(
        `UPDATE router_operations
         SET status=$1, finished_at=now(), result=$2::jsonb, previous_state=$3::jsonb
         WHERE id=$4
         RETURNING *`,
        [
          finalStatus,
          JSON.stringify(finalResult),
          previousDmz ? JSON.stringify(previousDmz) : null,
          lockedOp.id,
        ],
      );
      await onAudit?.(tx, "router.operation.finished", finalStatus, updated.id);
      return updated;
    });

    return { operation: serializeOperation(finalized), created: true };
  }

  async function resolve({ user, operationId, body, onAudit } = {}) {
    if (!user) throw new HttpError(401, "Entre para continuar.");
    if (user.role !== "admin") throw new HttpError(403, "Acesso não autorizado.");
    const opId = parsePositiveId(operationId, "Operação não encontrada.");
    const { reason } = validateResolutionInput(body);

    const updated = await db.transaction(async (tx) => {
      const {
        rows: [op],
      } = await tx.query(
        "SELECT * FROM router_operations WHERE id=$1 FOR UPDATE",
        [opId],
      );
      if (!op) throw new HttpError(404, "Operação não encontrada.");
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

  async function reconcileInterrupted() {
    const summary = { checked: 0, confirmed: 0, inconclusive: 0 };

    while (true) {
      const outcome = await db.transaction(async (tx) => {
        const {
          rows: [op],
        } = await tx.query(
          `SELECT * FROM router_operations
           WHERE status = 'running'
           ORDER BY id ASC
           FOR UPDATE SKIP LOCKED
           LIMIT 1`,
        );
        if (!op) return null;

        let finalStatus = "inconclusive";
        let finalResult = {
          ok: false,
          code: "interrupted",
          message:
            "Operação interrompida antes da confirmação; resolução administrativa necessária.",
          reconciled: true,
        };

        // Never treat current conntrack state as ex-post proof, and never re-send execute().
        if (
          (op.type === "port_forward" || op.type === "dmz") &&
          typeof routerService?.openTarget === "function"
        ) {
          const {
            rows: [router],
          } = await tx.query(
            `SELECT r.*, c.active AS company_active
             FROM routers r
             JOIN companies c ON c.id = r.company_id
             WHERE r.company_id=$1 AND r.id=$2`,
            [op.company_id, op.router_id],
          );

          if (
            router &&
            router.company_active &&
            router.active &&
            router.connection_status === "valid" &&
            router.connection_tested_version === op.config_version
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
                      previousDmz: op.previous_state ?? null,
                      reconciled: true,
                    });
                  }
                }
              } catch {
                // Keep fail-closed inconclusive on read/verify failure.
              } finally {
                clearTimeout(timer);
                if (typeof target?.close === "function") {
                  await target.close().catch(() => {});
                }
              }
            }
          }
        }

        await tx.query(
          `UPDATE router_operations
           SET status=$1, finished_at=now(), result=$2::jsonb
           WHERE id=$3`,
          [finalStatus, JSON.stringify(finalResult), op.id],
        );
        return finalStatus;
      });

      if (!outcome) break;
      summary.checked++;
      if (outcome === "confirmed") summary.confirmed++;
      else summary.inconclusive++;
    }

    return summary;
  }

  return {
    list,
    execute,
    resolve,
    beforeRouterUpdate,
    reconcileInterrupted,
  };
}
