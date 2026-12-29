import { HttpError, badRequest } from "../errors.mjs";
import { createRouterVault } from "./credentials.mjs";
import { createAdapterRegistry } from "./adapters/index.mjs";
import { createRouterRepository, normalizeRouterRow, toRouterDto } from "./repository.mjs";
import {
  checkNatCompatibility,
  hasRouteSeparation,
  validateHttpsTrustProfile,
  validateLanNetworks,
  validateManagementHost,
  validateManagementPort,
  validateSshFingerprint,
  validateWanTargets,
} from "./network.mjs";

const ALLOWED_STATUSES = new Set([
  "untested",
  "valid",
  "no_route",
  "identity_mismatch",
  "auth_failed",
  "unsupported_version",
  "timeout",
  "error",
]);

const READ_ONLY_FIELDS = [
  "id",
  "companyId",
  "configVersion",
  "hasCredential",
  "observedModel",
  "observedIdentity",
  "connectionStatus",
  "connectionTestedAt",
  "connectionTestedVersion",
  "availableActions",
];

function sanitizeObservedToken(value, maxLen = 64) {
  if (typeof value !== "string") return null;
  const clean = value.replace(/[\x00-\x1f\x7f]/g, "").trim();
  if (!clean) return null;
  return clean.slice(0, maxLen);
}

function validateName(raw) {
  if (typeof raw !== "string") throw badRequest("Nome do roteador inválido.");
  const name = raw.trim();
  if (name.length < 2 || name.length > 100 || /[\x00-\x1f\x7f]/.test(name)) {
    throw badRequest("Nome do roteador deve ter entre 2 e 100 caracteres válidos.");
  }
  return name;
}

function validateBrandAndModel(brand, model) {
  if (brand !== "huawei" && brand !== "mikrotik") {
    throw badRequest("Marca inválida. Use 'huawei' ou 'mikrotik'.");
  }
  if (typeof model !== "string") throw badRequest("Modelo inválido.");
  const cleanModel = model.trim();
  if (brand === "huawei" && cleanModel !== "AR280") {
    throw badRequest("Modelo Huawei suportado é 'AR280'.");
  }
  if (
    cleanModel.length < 2 ||
    cleanModel.length > 64 ||
    /[\x00-\x1f\x7f]/.test(cleanModel)
  ) {
    throw badRequest("Modelo inválido.");
  }
  return { brand, model: cleanModel };
}

function validateTransport(transport) {
  if (transport !== "ssh" && transport !== "https") {
    throw badRequest("Transporte inválido. Use 'ssh' ou 'https'.");
  }
  return transport;
}

function validateUsername(raw) {
  if (typeof raw !== "string") throw badRequest("Usuário do roteador inválido.");
  const username = raw.trim();
  if (
    username.length < 1 ||
    username.length > 64 ||
    username !== raw.trim() ||
    /[\x00-\x20\x7f]/.test(username)
  ) {
    throw badRequest("Usuário do roteador inválido.");
  }
  return username;
}

function validatePassword(raw) {
  if (typeof raw !== "string" || raw.length < 1 || raw.length > 512 || raw.includes("\x00")) {
    throw badRequest("Senha do roteador inválida.");
  }
  return raw;
}

function assertBodyObject(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw badRequest("Dados do roteador inválidos.");
  }
  for (const field of READ_ONLY_FIELDS) {
    if (Object.hasOwn(body, field)) {
      throw badRequest(`Campo somente leitura não permitido na entrada: ${field}.`);
    }
  }
}

// Desfazer herda a publicação da criação correspondente.
const NAT_ACTIONS = new Set([
  "port_forward",
  "dmz",
  "port_forward_remove",
  "dmz_remove",
]);
const REMOVAL_COUNTERPART = Object.freeze({
  port_forward_remove: "port_forward",
  dmz_remove: "dmz",
});

function arraysEqual(a, b) {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

export function createRouterService({ db, config, adapters = null, repository = createRouterRepository() }) {
  const registry = createAdapterRegistry({ config, overrides: adapters });

  function getVault() {
    try {
      return createRouterVault(config?.routerCredentialKey);
    } catch (error) {
      throw new HttpError(503, error.message);
    }
  }

  function buildTrustPayload(router, { requireConfigured = true } = {}) {
    if (router.transport === "ssh") {
      if (!router.sshHostFingerprint) {
        throw new HttpError(422, "Impressão digital SSH não configurada para o roteador.");
      }
      return {
        sshHostFingerprint: validateSshFingerprint(router.sshHostFingerprint),
      };
    }
    if (!router.httpsTrustProfile) {
      throw new HttpError(422, "Perfil de confiança HTTPS não configurado para o roteador.");
    }
    if (requireConfigured) {
      validateHttpsTrustProfile(router.httpsTrustProfile, config);
    }
    return {
      httpsTrustProfileName: router.httpsTrustProfile,
      httpsTrustProfile: config?.routerHttpsTrustProfiles?.[router.httpsTrustProfile],
    };
  }

  function computeActions(routerRow, observedState = undefined) {
    const r = normalizeRouterRow(routerRow);
    if (!r || !r.active) return [];
    if (r.connectionStatus !== "valid") return [];
    if (r.connectionTestedVersion !== r.configVersion) return [];

    const adapter = registry.resolve({
      brand: r.brand,
      model: r.model,
      transport: r.transport,
    });
    if (!adapter || typeof adapter.supportedActions !== "function") return [];

    const rawSupported = adapter.supportedActions({
      ...r,
      ...(observedState !== undefined ? { observedState } : {}),
    });
    if (!Array.isArray(rawSupported)) return [];

    const nat = checkNatCompatibility({
      lanNetworks: r.lanNetworks,
      wanTargets: r.wanTargets,
      observedState,
    });
    // Leitura nova sem topologia completa nunca publica NAT, em nenhuma marca.
    const freshTopologyIncomplete =
      observedState !== undefined &&
      (!observedState ||
        typeof observedState !== "object" ||
        observedState.incomplete === true ||
        !Array.isArray(observedState.lanNetworks) ||
        !Array.isArray(observedState.wanTargets));
    const natReady = nat.ready && !freshTopologyIncomplete;

    const filtered = rawSupported.filter((action) => {
      if (NAT_ACTIONS.has(action)) return natReady;
      return action === "conntrack_clear";
    });

    // When called without fresh observedState on a persisted DB row, preserve
    // any NAT divergence blocking recorded during the last connection-test.
    const hasPersistedActions =
      observedState === undefined &&
      routerRow &&
      (Object.hasOwn(routerRow, "available_actions") ||
        Object.hasOwn(routerRow, "availableActions"));
    if (hasPersistedActions) {
      const persisted = new Set(r.availableActions);
      return filtered.filter((action) =>
        persisted.has(REMOVAL_COUNTERPART[action] ?? action),
      );
    }
    return filtered;
  }

  async function assertNoActiveConflict(tx, { companyId, managementHost, excludeRouterId = null }) {
    const conflicts = await repository.findActiveTargetConflicts(tx, {
      companyId,
      managementHost,
      excludeRouterId,
    });
    for (const conflict of conflicts) {
      if (!hasRouteSeparation(companyId, conflict.company_id, config)) {
        throw new HttpError(
          409,
          "Destino de gerenciamento já está ativo em outra empresa sem separação de rota.",
        );
      }
    }
  }

  async function runTx(tx, fn) {
    if (tx) return fn(tx);
    return db.transaction(fn);
  }

  return {
    actionsFor(routerRow) {
      return computeActions(routerRow);
    },

    async listRouters({ companyId, tx = null }) {
      const rows = await repository.listByCompany(tx ?? db, companyId);
      return rows.map((row) => toRouterDto(row, computeActions(row)));
    },

    async getRouter({ companyId, routerId, tx = null }) {
      const row = await repository.findById(tx ?? db, { companyId, routerId });
      if (!row) throw new HttpError(404, "Roteador não encontrado.");
      return toRouterDto(row, computeActions(row));
    },

    async createRouter({ companyId, input, tx = null }) {
      assertBodyObject(input);
      // Fail closed if vault key is missing before inserting anything.
      const vault = getVault();
      const name = validateName(input.name);
      const { brand, model } = validateBrandAndModel(input.brand, input.model);
      const transport = validateTransport(input.transport);
      const managementHost = validateManagementHost(input.managementHost, { config, companyId });
      const managementPort = validateManagementPort(input.managementPort);
      const username = validateUsername(input.username);
      const password = validatePassword(input.password);
      const active = input.active === undefined ? true : Boolean(input.active);
      if (input.active !== undefined && typeof input.active !== "boolean") {
        throw badRequest("Campo 'active' deve ser booleano.");
      }

      let sshHostFingerprint = null;
      let httpsTrustProfile = null;
      if (transport === "ssh") {
        sshHostFingerprint = validateSshFingerprint(input.sshHostFingerprint);
        if (input.httpsTrustProfile != null) {
          throw badRequest("httpsTrustProfile não se aplica ao transporte SSH.");
        }
      } else {
        httpsTrustProfile = validateHttpsTrustProfile(input.httpsTrustProfile, config);
        if (input.sshHostFingerprint != null) {
          throw badRequest("sshHostFingerprint não se aplica ao transporte HTTPS.");
        }
      }

      const lanNetworks = validateLanNetworks(input.lanNetworks);
      const wanTargets = validateWanTargets(input.wanTargets, { managementHost });

      const created = await runTx(tx, async (client) => {
        if (active) {
          await repository.lockTargetKeys(client, [managementHost]);
          await assertNoActiveConflict(client, {
            companyId,
            managementHost,
          });
        }
        const row = await repository.insertRouter(client, {
          companyId,
          name,
          brand,
          model,
          managementHost,
          managementPort,
          transport,
          username,
          active,
          sshHostFingerprint,
          httpsTrustProfile,
          lanNetworks,
          wanTargets,
        });
        const sealed = vault.seal(password, row.id);
        await repository.upsertCredential(client, row.id, sealed);
        return { ...row, has_credential: true };
      });

      return toRouterDto(created, []);
    },

    async updateRouter({ companyId, routerId, input, beforeRouterUpdate = null, tx = null }) {
      assertBodyObject(input);
      const has = (key) => Object.hasOwn(input, key) && input[key] !== undefined;

      const updated = await runTx(tx, async (client) => {
        const currentRaw = await repository.findById(client, {
          companyId,
          routerId,
          forUpdate: true,
        });
        if (!currentRaw) throw new HttpError(404, "Roteador não encontrado.");

        if (typeof beforeRouterUpdate === "function") {
          await beforeRouterUpdate({ tx: client, companyId, routerId });
        }

        const current = normalizeRouterRow(currentRaw);
        const name = has("name") ? validateName(input.name) : current.name;
        const nextBrand = has("brand") ? input.brand : current.brand;
        const nextModel = has("model") ? input.model : current.model;
        const { brand, model } = validateBrandAndModel(nextBrand, nextModel);
        const transport = has("transport") ? validateTransport(input.transport) : current.transport;
        let active = current.active;
        if (has("active")) {
          if (typeof input.active !== "boolean") {
            throw badRequest("Campo 'active' deve ser booleano.");
          }
          active = input.active;
        }
        const managementHost =
          has("managementHost") || active
            ? validateManagementHost(
                has("managementHost") ? input.managementHost : current.managementHost,
                { config, companyId },
              )
            : current.managementHost;
        const managementPort = has("managementPort")
          ? validateManagementPort(input.managementPort)
          : current.managementPort;
        const username = has("username") ? validateUsername(input.username) : current.username;

        let sshHostFingerprint = current.sshHostFingerprint;
        let httpsTrustProfile = current.httpsTrustProfile;
        if (transport === "ssh") {
          if (has("httpsTrustProfile") && input.httpsTrustProfile !== null) {
            throw badRequest("httpsTrustProfile não se aplica ao transporte SSH.");
          }
          httpsTrustProfile = null;
          sshHostFingerprint = has("sshHostFingerprint")
            ? validateSshFingerprint(input.sshHostFingerprint)
            : sshHostFingerprint
              ? validateSshFingerprint(sshHostFingerprint)
              : (() => {
                  throw badRequest("sshHostFingerprint obrigatório para transporte SSH.");
                })();
        } else {
          if (has("sshHostFingerprint") && input.sshHostFingerprint !== null) {
            throw badRequest("sshHostFingerprint não se aplica ao transporte HTTPS.");
          }
          sshHostFingerprint = null;
          httpsTrustProfile = has("httpsTrustProfile")
            ? validateHttpsTrustProfile(input.httpsTrustProfile, config)
            : httpsTrustProfile
              ? validateHttpsTrustProfile(httpsTrustProfile, config)
              : (() => {
                  throw badRequest("httpsTrustProfile obrigatório para transporte HTTPS.");
                })();
        }

        const lanNetworks = has("lanNetworks")
          ? validateLanNetworks(input.lanNetworks)
          : current.lanNetworks;
        const wanTargets = has("wanTargets")
          ? validateWanTargets(input.wanTargets, { managementHost })
          : validateWanTargets(current.wanTargets, { managementHost });

        let passwordChanged = false;
        let sealedPassword = null;
        if (has("password")) {
          const pwd = validatePassword(input.password);
          const vault = getVault();
          sealedPassword = vault.seal(pwd, current.id);
          passwordChanged = true;
        }

        if (active) {
          await repository.lockTargetKeys(client, [
            current.managementHost,
            managementHost,
          ]);
          await assertNoActiveConflict(client, {
            companyId,
            managementHost,
            excludeRouterId: current.id,
          });
        }

        const targetChanged =
          brand !== current.brand ||
          model !== current.model ||
          managementHost !== current.managementHost ||
          managementPort !== current.managementPort ||
          transport !== current.transport ||
          sshHostFingerprint !== current.sshHostFingerprint ||
          httpsTrustProfile !== current.httpsTrustProfile;

        const contextChanged =
          targetChanged ||
          username !== current.username ||
          active !== current.active ||
          passwordChanged ||
          !arraysEqual(lanNetworks, current.lanNetworks) ||
          !arraysEqual(wanTargets, current.wanTargets);

        const nextConfigVersion = contextChanged
          ? current.configVersion + 1
          : current.configVersion;

        const nextFields = {
          name,
          brand,
          model,
          managementHost,
          managementPort,
          transport,
          username,
          firmware: targetChanged ? null : current.firmware,
          observedModel: contextChanged ? null : current.observedModel,
          observedIdentity: contextChanged ? null : current.observedIdentity,
          active,
          configVersion: nextConfigVersion,
          sshHostFingerprint,
          httpsTrustProfile,
          lanNetworks,
          wanTargets,
          connectionStatus: contextChanged ? "untested" : current.connectionStatus,
          connectionTestedAt: contextChanged ? null : current.connectionTestedAt,
          connectionTestedVersion: contextChanged ? null : current.connectionTestedVersion,
          availableActions: contextChanged ? [] : current.availableActions,
        };

        const row = await repository.updateRouter(client, {
          companyId,
          routerId,
          fields: nextFields,
        });
        if (passwordChanged && sealedPassword) {
          await repository.upsertCredential(client, current.id, sealedPassword);
        }
        return { ...row, has_credential: current.hasCredential || passwordChanged };
      });

      return toRouterDto(updated, computeActions(updated));
    },

    async testConnection({ companyId, routerId, signal, beforeRouterUpdate = null }) {
      const rawRow = await repository.findById(db, { companyId, routerId });
      if (!rawRow) throw new HttpError(404, "Roteador não encontrado.");
      const router = normalizeRouterRow(rawRow);
      if (!router.active) {
        throw new HttpError(409, "Roteador desativado não pode ser testado.");
      }

      // Validate network allowlist, separation, trust profile, and secret before connecting.
      validateManagementHost(router.managementHost, { config, companyId });
      validateWanTargets(router.wanTargets, { managementHost: router.managementHost });
      await assertNoActiveConflict(db, {
        companyId,
        managementHost: router.managementHost,
        excludeRouterId: router.id,
      });

      const trust = buildTrustPayload(router);
      const encrypted = await repository.getEncryptedSecret(db, router.id);
      if (!encrypted) {
        throw new HttpError(409, "Credencial do roteador não configurada.");
      }
      const password = getVault().open(encrypted, router.id);
      const adapter = registry.resolve({
        brand: router.brand,
        model: router.model,
        transport: router.transport,
      });

      let result;
      if (!adapter) {
        result = {
          status: "unsupported_version",
          firmware: null,
          identity: null,
          observedState: null,
        };
      } else {
        try {
          result = await adapter.testConnection({
            target: {
              host: router.managementHost,
              port: router.managementPort,
              model: router.model,
            },
            credentials: {
              username: router.username,
              password,
            },
            trust,
            timeoutMs: config?.routerConnectTimeoutMs ?? 5000,
            signal,
          });
        } catch {
          result = { status: "error", firmware: null, identity: null, observedState: null };
        }
      }

      const status = ALLOWED_STATUSES.has(result?.status) ? result.status : "error";
      const firmware = sanitizeObservedToken(result?.firmware, 64);
      const observedModel = sanitizeObservedToken(result?.model, 64);
      const observedIdentity = sanitizeObservedToken(result?.identity, 64);
      const testedAt = new Date().toISOString();

      const candidateRow = {
        ...rawRow,
        firmware,
        observed_model: observedModel,
        observed_identity: observedIdentity,
        connection_status: status,
        connection_tested_version: router.configVersion,
      };
      const actions =
        status === "valid"
          ? computeActions(candidateRow, result?.observedState ?? null)
          : [];

      const saved = await db.transaction(async (tx) => {
        if (typeof beforeRouterUpdate === "function") {
          await repository.findById(tx, { companyId, routerId, forUpdate: true });
          await beforeRouterUpdate({ tx, companyId, routerId });
        }
        const updated = await repository.saveConnectionTest(tx, {
          companyId,
          routerId,
          expectedConfigVersion: router.configVersion,
          status,
          firmware,
          observedModel,
          observedIdentity,
          testedAt,
          availableActions: actions,
        });
        if (!updated) {
          throw new HttpError(
            409,
            "Configuração do roteador foi alterada durante o teste de conexão.",
          );
        }
        return { ...updated, has_credential: true };
      });

      return toRouterDto(saved, actions);
    },

    async openTarget(routerRow, { signal, tx = null } = {}) {
      const exec = tx ?? db;
      const r = normalizeRouterRow(routerRow);
      if (!r || !r.active) {
        const err = new HttpError(409, "Roteador inativo.");
        err.code = "PRECONDITION_FAILED";
        err.preSend = true;
        throw err;
      }
      if (r.connectionStatus !== "valid" || r.connectionTestedVersion !== r.configVersion) {
        const err = new HttpError(409, "Teste de conexão válido e atualizado é obrigatório.");
        err.code = "PRECONDITION_FAILED";
        err.preSend = true;
        throw err;
      }
      if (signal?.aborted) {
        const err = new HttpError(504, "Operação cancelada antes de conectar.");
        err.code = "TIMEOUT";
        err.preSend = true;
        throw err;
      }

      validateManagementHost(r.managementHost, { config, companyId: r.companyId });
      validateWanTargets(r.wanTargets, { managementHost: r.managementHost });
      await assertNoActiveConflict(exec, {
        companyId: r.companyId,
        managementHost: r.managementHost,
        excludeRouterId: r.id,
      });

      const trust = buildTrustPayload(r);
      const adapter = registry.resolve({
        brand: r.brand,
        model: r.model,
        transport: r.transport,
      });
      if (!adapter || typeof adapter.open !== "function") {
        const err = new HttpError(422, "Adaptador indisponível para este equipamento.");
        err.code = "UNSUPPORTED_VERSION";
        err.preSend = true;
        throw err;
      }

      const encrypted = await repository.getEncryptedSecret(exec, r.id);
      if (!encrypted) {
        const err = new HttpError(409, "Credencial do roteador não configurada.");
        err.code = "PRECONDITION_FAILED";
        err.preSend = true;
        throw err;
      }
      const password = getVault().open(encrypted, r.id);

      let handle;
      try {
        handle = await adapter.open({
          target: {
            host: r.managementHost,
            port: r.managementPort,
            model: r.model,
          },
          expectedProfile: {
            model: r.observedModel ?? null,
            firmware: r.firmware ?? null,
          },
          credentials: {
            username: r.username,
            password,
          },
          trust,
          timeoutMs: config?.routerConnectTimeoutMs ?? 5000,
          signal,
        });
      } catch (error) {
        if (error?.code === "ROUTER_PROFILE_CHANGED" && error?.preSend !== false) {
          await repository.invalidateConnectionDiagnostics(exec, {
            companyId: r.companyId,
            routerId: r.id,
            expectedConfigVersion: r.configVersion,
          });
          const mapped = new HttpError(
            409,
            "Perfil observado do equipamento mudou antes do envio; execute novo teste de conexão.",
          );
          mapped.code = "PRECONDITION_FAILED";
          mapped.preSend = true;
          throw mapped;
        }
        throw error;
      }

      const allowedAtOpen = computeActions(routerRow);

      return {
        async readState(context, options) {
          if (
            context?.type !== undefined &&
            (typeof context.type !== "string" || !allowedAtOpen.includes(context.type))
          ) {
            const err = new HttpError(409, "Ação não autorizada ou incompatível com este roteador.");
            err.code = "PRECONDITION_FAILED";
            err.preSend = true;
            throw err;
          }
          return handle.readState(context, options);
        },
        async execute(action, options) {
          if (!action || typeof action !== "object" || !allowedAtOpen.includes(action.type)) {
            const err = new HttpError(409, "Ação não autorizada ou incompatível com este roteador.");
            err.code = "PRECONDITION_FAILED";
            err.preSend = true;
            throw err;
          }
          return handle.execute(action, options);
        },
        async verify(context, options) {
          return handle.verify(context, options);
        },
        async listManagedRules(context, options) {
          const canList = allowedAtOpen.some(
            (action) => REMOVAL_COUNTERPART[action] !== undefined,
          );
          if (!canList || typeof handle.listManagedRules !== "function") {
            const err = new HttpError(409, "Leitura de regras indisponível para este roteador.");
            err.code = "PRECONDITION_FAILED";
            err.preSend = true;
            throw err;
          }
          return handle.listManagedRules(context, options);
        },
        async close() {
          await handle.close();
        },
      };
    },
  };
}
