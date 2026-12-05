import { createHash, timingSafeEqual } from "node:crypto";
import { Client as SshClient } from "ssh2";
import { HttpError } from "../../errors.mjs";
import { validateSshFingerprint } from "../network.mjs";

export const HUAWEI_AR280_SUPPORTED_MODEL = "AR280";
export const HUAWEI_AR280_SUPPORTED_FIRMWARE = "V600R025C10SPC200B833";

const READ_ONLY_VERSION_CMD = "display version";
const MAX_OUTPUT_BYTES = 256 * 1024;

export class SshCommandError extends Error {
  constructor(probeStatus, message, code = probeStatus?.toUpperCase?.() ?? "CONNECTION_ERROR") {
    super(message);
    this.name = "SshCommandError";
    this.probeStatus = probeStatus;
    this.code = code;
  }
}

function combineSignals(primary, secondary) {
  if (primary && secondary && typeof AbortSignal.any === "function") {
    return AbortSignal.any([primary, secondary]);
  }
  return secondary ?? primary ?? undefined;
}

function sanitizeShortToken(value, maxLen = 64) {
  if (typeof value !== "string") return null;
  const clean = value.replace(/[\x00-\x1f\x7f]/g, "").trim();
  if (!clean || clean.length > maxLen) return null;
  return clean;
}

function findFirstString(obj, keys, depth = 0) {
  if (!obj || typeof obj !== "object" || depth > 5) return null;
  if (Array.isArray(obj)) {
    for (const item of obj) {
      const found = findFirstString(item, keys, depth + 1);
      if (found) return found;
    }
    return null;
  }
  for (const key of keys) {
    if (typeof obj[key] === "string" && obj[key].trim()) {
      return obj[key].trim();
    }
  }
  for (const val of Object.values(obj)) {
    if (val && typeof val === "object") {
      const found = findFirstString(val, keys, depth + 1);
      if (found) return found;
    }
  }
  return null;
}

function findStringArray(obj, keys, depth = 0) {
  if (!obj || typeof obj !== "object" || depth > 5) return undefined;
  for (const key of keys) {
    if (Array.isArray(obj[key])) {
      return obj[key].filter((x) => typeof x === "string" && x.trim()).map((x) => x.trim());
    }
  }
  for (const val of Object.values(obj)) {
    if (val && typeof val === "object") {
      const found = findStringArray(val, keys, depth + 1);
      if (found !== undefined) return found;
    }
  }
  return undefined;
}

export function parseHuaweiIdentity(rawOutput) {
  if (typeof rawOutput !== "string" || !rawOutput.trim() || rawOutput.length > MAX_OUTPUT_BYTES) {
    return { model: null, firmware: null, identity: null, observedState: null };
  }
  const trimmed = rawOutput.trim();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      const json = JSON.parse(trimmed);
      const model = sanitizeShortToken(
        findFirstString(json, ["model", "device-model", "product-name", "productName", "boardType"]),
      );
      const firmware = sanitizeShortToken(
        findFirstString(json, ["version", "firmware", "software-version", "softwareVersion", "vrpVersion"]),
      );
      const identity = sanitizeShortToken(
        findFirstString(json, ["sysname", "hostname", "identity", "system-name"]),
      );
      const lanNetworks = findStringArray(json, ["lanNetworks", "lan-networks"]);
      const wanTargets = findStringArray(json, ["wanTargets", "wan-targets"]);
      const observedState =
        lanNetworks !== undefined || wanTargets !== undefined
          ? {
              ...(lanNetworks !== undefined ? { lanNetworks } : {}),
              ...(wanTargets !== undefined ? { wanTargets } : {}),
            }
          : null;
      return { model, firmware, identity, observedState };
    } catch {
      return { model: null, firmware: null, identity: null, observedState: null };
    }
  }

  // Fallback defensive line-based extraction for classic display version text
  const lines = trimmed.split(/\r?\n/).slice(0, 60);
  let firmware = null;
  let model = null;
  let identity = null;
  for (const line of lines) {
    const fwMatch = line.match(/\b(V\d{3}R\d{3}C\d{2}(?:SPC\d+)?(?:B\d+)?)\b/);
    if (fwMatch && !firmware) firmware = sanitizeShortToken(fwMatch[1]);
    const modelMatch = line.match(/\b(?:Huawei\s+(?:eKit\s+)?|AR)(AR280|280|[A-Z]{2}\d{3,4}[A-Z0-9-]*)\b/i);
    if (modelMatch && !model) {
      const token = modelMatch[1].toUpperCase();
      model = sanitizeShortToken(token === "280" ? "AR280" : token);
    }
    const sysMatch = line.match(/^(?:sysname|hostname)\s*[:=]?\s*([A-Za-z0-9._-]{1,64})$/i);
    if (sysMatch && !identity) identity = sanitizeShortToken(sysMatch[1]);
  }
  return { model, firmware, identity, observedState: null };
}

function fingerprintMatches(rawHostKey, expectedFingerprint) {
  if (!Buffer.isBuffer(rawHostKey) || rawHostKey.length === 0) return false;
  const actual = `SHA256:${createHash("sha256").update(rawHostKey).digest("base64").replace(/=+$/, "")}`;
  const left = Buffer.from(actual);
  const right = Buffer.from(expectedFingerprint);
  return left.length === right.length && timingSafeEqual(left, right);
}

function classifySshError(error, { hostMismatch, timedOut }) {
  if (hostMismatch) return "identity_mismatch";
  if (timedOut || error?.code === "ETIMEDOUT" || /Timed out/i.test(error?.message ?? "")) {
    return "timeout";
  }
  if (error?.level === "client-authentication") return "auth_failed";
  if (["EHOSTUNREACH", "ENETUNREACH", "ECONNREFUSED", "ECONNRESET", "ENOTFOUND"].includes(error?.code)) {
    return "no_route";
  }
  return "error";
}

function openSshSession({ sshClientFactory, host, port, username, password, expectedFingerprint, timeoutMs, signal }) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      return reject(
        new SshCommandError("timeout", "Conexão SSH cancelada por tempo limite.", "TIMEOUT"),
      );
    }
    const client = sshClientFactory();
    let settled = false;
    let hostMismatch = false;
    let timedOut = false;

    const cleanup = () => {
      clearTimeout(timer);
      if (signal) signal.removeEventListener("abort", onAbort);
    };

    const fail = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      try {
        client.destroy();
      } catch {}
      const probeStatus = classifySshError(err, { hostMismatch, timedOut });
      reject(
        new SshCommandError(
          probeStatus,
          probeStatus === "timeout"
            ? "Tempo limite esgotado na conexão SSH."
            : `Falha na sessão SSH (${probeStatus}).`,
          probeStatus.toUpperCase(),
        ),
      );
    };

    const onAbort = () => {
      timedOut = true;
      fail(new Error("Timed out"));
    };

    const timer = setTimeout(() => {
      timedOut = true;
      fail(new Error("Timed out"));
    }, timeoutMs);
    timer.unref?.();

    if (signal) signal.addEventListener("abort", onAbort, { once: true });

    client.on("error", (err) => fail(err));
    client.once("ready", () => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(client);
    });

    client.connect({
      host,
      port,
      username,
      password,
      readyTimeout: timeoutMs,
      tryKeyboard: false,
      hostVerifier: (rawKey) => {
        const ok = fingerprintMatches(rawKey, expectedFingerprint);
        if (!ok) hostMismatch = true;
        return ok;
      },
    });
  });
}

function execReadOnlyCommand(client, command, timeoutMs, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      return reject(
        new SshCommandError("timeout", "Tempo limite esgotado na leitura SSH.", "TIMEOUT"),
      );
    }
    let settled = false;
    let timedOut = false;
    const chunks = [];
    let bytes = 0;

    const cleanup = () => {
      clearTimeout(timer);
      if (signal) signal.removeEventListener("abort", onAbort);
    };
    const onAbort = () => {
      if (settled) return;
      settled = true;
      timedOut = true;
      cleanup();
      reject(
        new SshCommandError("timeout", "Tempo limite esgotado na leitura SSH.", "TIMEOUT"),
      );
    };
    const timer = setTimeout(() => {
      timedOut = true;
      onAbort();
    }, timeoutMs);
    timer.unref?.();
    if (signal) signal.addEventListener("abort", onAbort, { once: true });

    client.exec(command, (err, stream) => {
      if (err) {
        if (settled) return;
        settled = true;
        cleanup();
        const status = timedOut ? "timeout" : "error";
        return reject(
          new SshCommandError(
            status,
            status === "timeout"
              ? "Tempo limite esgotado na leitura SSH."
              : "Falha ao executar leitura somente-leitura via SSH.",
            status === "timeout" ? "TIMEOUT" : "CONNECTION_ERROR",
          ),
        );
      }
      stream.on("data", (chunk) => {
        bytes += chunk.length;
        if (bytes > MAX_OUTPUT_BYTES) {
          if (!settled) {
            settled = true;
            cleanup();
            reject(
              new SshCommandError(
                "error",
                "Resposta do comando SSH excedeu o limite permitido.",
                "CONNECTION_ERROR",
              ),
            );
          }
          return;
        }
        chunks.push(chunk);
      });
      stream.stderr?.on("data", () => {});
      stream.on("close", () => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve(Buffer.concat(chunks).toString("utf8"));
      });
    });
  });
}

export function createHuaweiAr280Adapter({
  sshClientFactory = () => new SshClient(),
  connectTimeoutMs = 5000,
} = {}) {
  async function connectAndProbe({ target, credentials, trust, timeoutMs = connectTimeoutMs, signal }) {
    const expectedFingerprint = validateSshFingerprint(trust?.sshHostFingerprint);
    if (!credentials?.username || !credentials?.password) {
      return { status: "auth_failed", firmware: null, identity: null, observedState: null, client: null };
    }
    let client;
    try {
      client = await openSshSession({
        sshClientFactory,
        host: target.host,
        port: target.port,
        username: credentials.username,
        password: credentials.password,
        expectedFingerprint,
        timeoutMs,
        signal,
      });
    } catch (failure) {
      return {
        status:
          failure?.probeStatus ??
          (typeof failure?.status === "string" ? failure.status : "error"),
        firmware: null,
        identity: null,
        observedState: null,
        client: null,
      };
    }

    try {
      const output = await execReadOnlyCommand(client, READ_ONLY_VERSION_CMD, timeoutMs, signal);
      const parsed = parseHuaweiIdentity(output);
      if (!parsed.model && !parsed.firmware && !parsed.identity) {
        return {
          status: "error",
          firmware: null,
          identity: null,
          observedState: parsed.observedState,
          client,
        };
      }
      if (!parsed.model || parsed.model.toUpperCase() !== HUAWEI_AR280_SUPPORTED_MODEL) {
        return {
          status: "identity_mismatch",
          firmware: parsed.firmware,
          identity: parsed.identity,
          observedState: parsed.observedState,
          client,
        };
      }
      if (parsed.firmware !== HUAWEI_AR280_SUPPORTED_FIRMWARE) {
        return {
          status: "unsupported_version",
          firmware: parsed.firmware,
          identity: parsed.identity,
          observedState: parsed.observedState,
          client,
        };
      }
      return {
        status: "valid",
        firmware: parsed.firmware,
        identity: parsed.identity,
        observedState: parsed.observedState,
        client,
      };
    } catch (failure) {
      return {
        status:
          failure?.probeStatus ??
          (typeof failure?.status === "string" ? failure.status : "error"),
        firmware: null,
        identity: null,
        observedState: null,
        client,
      };
    }
  }

  return {
    brand: "huawei",
    model: HUAWEI_AR280_SUPPORTED_MODEL,
    transport: "ssh",
    supportedActions() {
      // Production Huawei AR280 is read-only verified in RESUMO.md; no write actions
      // may be published or enabled without bench evidence.
      return [];
    },
    async testConnection(params) {
      const { client, ...result } = await connectAndProbe(params);
      if (client) {
        try {
          client.end();
        } catch {}
      }
      return result;
    },
    async open(params) {
      const { client, status, firmware, identity, observedState } = await connectAndProbe(params);
      if (status !== "valid" || !client) {
        if (client) {
          try {
            client.end();
          } catch {}
        }
        const err = new HttpError(
          status === "timeout" ? 504 : status === "unsupported_version" ? 422 : 502,
          `Falha ao abrir conexão segura com o roteador (${status}).`,
        );
        err.code = status.toUpperCase();
        err.preSend = true;
        throw err;
      }
      let closed = false;
      const close = async () => {
        if (closed) return;
        closed = true;
        try {
          client.end();
        } catch {}
      };
      return {
        async readState(_context, options) {
          if (closed) throw new Error("Conexão com o roteador já encerrada.");
          const raw = await execReadOnlyCommand(
            client,
            READ_ONLY_VERSION_CMD,
            params.timeoutMs ?? connectTimeoutMs,
            combineSignals(params.signal, options?.signal),
          );
          const parsed = parseHuaweiIdentity(raw);
          return {
            model: parsed.model ?? HUAWEI_AR280_SUPPORTED_MODEL,
            firmware: parsed.firmware ?? firmware,
            identity: parsed.identity ?? identity,
            ...(parsed.observedState ?? observedState ?? {}),
          };
        },
        async execute() {
          const err = new HttpError(
            501,
            "Escrita em produção no Huawei AR280 não habilitada sem homologação de bancada.",
          );
          err.code = "UNSUPPORTED_VERSION";
          err.preSend = true;
          throw err;
        },
        async verify() {
          return { verified: false, readOnly: true };
        },
        close,
      };
    },
  };
}
