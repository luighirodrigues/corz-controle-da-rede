import https from "node:https";
import { isIP } from "node:net";
import tls from "node:tls";

const DEFAULT_TIMEOUT_MS = 5000;
const DEFAULT_MAX_RESPONSE_BYTES = 1024 * 1024;
const ALLOWED_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE"]);

const NO_ROUTE_CODES = new Set([
  "EHOSTUNREACH",
  "ENETUNREACH",
  "ECONNREFUSED",
  "ECONNRESET",
  "ENOTFOUND",
  "EPIPE",
  "ECONNABORTED",
  "EAI_AGAIN",
]);

const TLS_MISMATCH_CODES = new Set([
  "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
  "SELF_SIGNED_CERT_IN_CHAIN",
  "DEPTH_ZERO_SELF_SIGNED_CERT",
  "CERT_HAS_EXPIRED",
  "CERT_NOT_YET_VALID",
  "CERT_UNTRUSTED",
  "CERT_REJECTED",
  "UNABLE_TO_GET_ISSUER_CERT",
  "UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
  "ERR_TLS_CERT_ALTNAME_INVALID",
  "ERR_TLS_CERT_PIN_MISMATCH",
  "HOSTNAME_MISMATCH",
]);

export class MikrotikRestError extends Error {
  constructor(probeStatus, message, code, httpStatus = null) {
    super(message);
    this.name = code === "TIMEOUT" ? "AbortError" : "MikrotikRestError";
    this.probeStatus = probeStatus;
    this.code = code;
    if (httpStatus !== null) {
      this.status = httpStatus;
      this.statusCode = httpStatus;
    }
  }
}

export function combineSignals(...signals) {
  const active = signals.filter(Boolean);
  if (active.length === 0) return undefined;
  if (active.length === 1) return active[0];
  if (typeof AbortSignal.any === "function") {
    return AbortSignal.any(active);
  }
  const controller = new AbortController();
  const onAbort = () => controller.abort();
  for (const sig of active) {
    if (sig.aborted) {
      controller.abort();
      return controller.signal;
    }
    sig.addEventListener("abort", onAbort, { once: true });
  }
  return controller.signal;
}

function classifyTransportError(error, { timedOut, aborted }) {
  if (
    timedOut ||
    aborted ||
    error?.name === "AbortError" ||
    error?.code === "ETIMEDOUT" ||
    error?.code === "ERR_TLS_HANDSHAKE_TIMEOUT"
  ) {
    return new MikrotikRestError(
      "timeout",
      "Tempo limite esgotado na comunicação HTTPS com o roteador.",
      "TIMEOUT",
    );
  }

  const code = String(error?.code ?? "");
  if (
    TLS_MISMATCH_CODES.has(code) ||
    code.startsWith("ERR_TLS_") ||
    code.startsWith("ERR_SSL_") ||
    code.startsWith("CERT_") ||
    code.startsWith("UNABLE_TO_") ||
    code.includes("SELF_SIGNED") ||
    code === "INVALID_CA" ||
    code === "INVALID_PURPOSE" ||
    code === "PATH_LENGTH_EXCEEDED"
  ) {
    return new MikrotikRestError(
      "identity_mismatch",
      "Certificado TLS do roteador divergente ou não confiável.",
      "IDENTITY_MISMATCH",
    );
  }

  if (NO_ROUTE_CODES.has(code)) {
    return new MikrotikRestError(
      "no_route",
      "Não foi possível alcançar o roteador MikroTik.",
      "NO_ROUTE",
    );
  }

  return new MikrotikRestError(
    "error",
    "Falha na comunicação HTTPS com o roteador MikroTik.",
    "CONNECTION_ERROR",
  );
}

function validateRequestPath(rawPath) {
  if (
    typeof rawPath !== "string" ||
    !rawPath.startsWith("/") ||
    rawPath.length > 512 ||
    /[\x00-\x20\x7f]/.test(rawPath)
  ) {
    throw new MikrotikRestError(
      "error",
      "Caminho REST do roteador inválido.",
      "CONNECTION_ERROR",
    );
  }
  return `/rest${rawPath}`;
}

export function createMikrotikRestClient({
  host,
  port,
  credentials,
  trustOptions,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  signal: clientSignal,
  maxResponseBytes = DEFAULT_MAX_RESPONSE_BYTES,
} = {}) {
  if (
    typeof host !== "string" ||
    host.length === 0 ||
    host.trim() !== host ||
    host.includes("%") ||
    isIP(host) === 0
  ) {
    throw new MikrotikRestError(
      "error",
      "Host do roteador MikroTik exige um endereço IP literal válido.",
      "CONNECTION_ERROR",
    );
  }
  if (
    typeof port !== "number" ||
    !Number.isInteger(port) ||
    port < 1 ||
    port > 65535
  ) {
    throw new MikrotikRestError(
      "error",
      "Porta do roteador MikroTik inválida (1 a 65535).",
      "CONNECTION_ERROR",
    );
  }
  if (!credentials?.username || !credentials?.password) {
    throw new MikrotikRestError(
      "auth_failed",
      "Credenciais do roteador ausentes.",
      "AUTH_FAILED",
      401,
    );
  }
  if (!trustOptions || trustOptions.rejectUnauthorized !== true) {
    throw new MikrotikRestError(
      "identity_mismatch",
      "Perfil de confiança HTTPS obrigatório.",
      "IDENTITY_MISMATCH",
    );
  }

  const effectiveTimeoutMs =
    Number.isInteger(timeoutMs) && timeoutMs > 0 ? timeoutMs : DEFAULT_TIMEOUT_MS;
  const effectiveMaxBytes =
    Number.isInteger(maxResponseBytes) && maxResponseBytes > 0
      ? maxResponseBytes
      : DEFAULT_MAX_RESPONSE_BYTES;
  const authHeader = `Basic ${Buffer.from(
    `${credentials.username}:${credentials.password}`,
    "utf8",
  ).toString("base64")}`;

  return function request(method, path, { body, signal: callSignal } = {}) {
    const cleanMethod = String(method ?? "").toUpperCase();
    if (!ALLOWED_METHODS.has(cleanMethod)) {
      return Promise.reject(
        new MikrotikRestError(
          "error",
          "Método HTTP não permitido para REST RouterOS.",
          "CONNECTION_ERROR",
        ),
      );
    }

    let fullPath;
    try {
      fullPath = validateRequestPath(path);
    } catch (err) {
      return Promise.reject(err);
    }

    const combinedSignal = combineSignals(clientSignal, callSignal);
    if (combinedSignal?.aborted) {
      return Promise.reject(
        new MikrotikRestError(
          "timeout",
          "Operação cancelada por tempo limite.",
          "TIMEOUT",
        ),
      );
    }

    let serializedBody = null;
    if (body !== undefined) {
      try {
        serializedBody = JSON.stringify(body);
      } catch {
        return Promise.reject(
          new MikrotikRestError(
            "error",
            "Corpo da requisição REST inválido.",
            "CONNECTION_ERROR",
          ),
        );
      }
    }

    return new Promise((resolve, reject) => {
      let settled = false;
      let timedOut = false;
      let aborted = false;
      let req = null;
      let activeRes = null;

      const cleanup = () => {
        clearTimeout(timer);
        if (combinedSignal) {
          combinedSignal.removeEventListener("abort", onAbort);
        }
      };

      const finishReject = (mappedError) => {
        if (settled) return;
        settled = true;
        cleanup();
        try {
          activeRes?.destroy();
        } catch {}
        try {
          req?.destroy();
        } catch {}
        reject(mappedError);
      };

      const finishResolve = (value) => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve(value);
      };

      const onAbort = () => {
        aborted = true;
        finishReject(classifyTransportError(null, { timedOut, aborted }));
      };

      const timer = setTimeout(() => {
        timedOut = true;
        finishReject(classifyTransportError(null, { timedOut, aborted }));
      }, effectiveTimeoutMs);
      timer.unref?.();

      if (combinedSignal) {
        combinedSignal.addEventListener("abort", onAbort, { once: true });
      }

      const expectedIdentity = trustOptions.servername || host;
      const reqHeaders = {
        accept: "application/json",
      };
      if (serializedBody !== null) {
        reqHeaders["content-type"] = "application/json";
        reqHeaders["content-length"] = String(Buffer.byteLength(serializedBody, "utf8"));
      }

      const requestOptions = {
        host,
        port,
        method: cleanMethod,
        path: fullPath,
        agent: false,
        rejectUnauthorized: true,
        minVersion: trustOptions.minVersion ?? "TLSv1.2",
        ...(trustOptions.ca ? { ca: trustOptions.ca } : {}),
        ...(trustOptions.servername && !isIP(trustOptions.servername)
          ? { servername: trustOptions.servername }
          : {}),
        headers: reqHeaders,
        checkServerIdentity(_hostname, cert) {
          const identityErr = tls.checkServerIdentity(
            expectedIdentity,
            cert,
          );
          if (identityErr) return identityErr;
          if (typeof trustOptions.verifySpki === "function") {
            if (!Buffer.isBuffer(cert?.raw) || !trustOptions.verifySpki(cert.raw)) {
              const pinErr = new Error(
                "Certificado HTTPS não corresponde ao pin SHA-256 configurado.",
              );
              pinErr.code = "ERR_TLS_CERT_PIN_MISMATCH";
              return pinErr;
            }
          }
          return undefined;
        },
      };

      try {
        req = https.request(requestOptions, (res) => {
          activeRes = res;
          const statusCode = Number(res.statusCode ?? 0);

          if (statusCode >= 300 && statusCode < 400) {
            res.resume();
            return finishReject(
              new MikrotikRestError(
                "error",
                `Redirecionamento HTTP ${statusCode} não permitido.`,
                "CONNECTION_ERROR",
                statusCode,
              ),
            );
          }

          const contentLengthHeader = res.headers["content-length"];
          if (contentLengthHeader !== undefined) {
            const declaredLength = Number(contentLengthHeader);
            if (Number.isFinite(declaredLength) && declaredLength > effectiveMaxBytes) {
              res.resume();
              return finishReject(
                new MikrotikRestError(
                  "error",
                  "Resposta do roteador excedeu o limite de tamanho permitido.",
                  "CONNECTION_ERROR",
                ),
              );
            }
          }

          if (statusCode === 204) {
            res.resume();
            return finishResolve(null);
          }

          const chunks = [];
          let totalBytes = 0;

          res.on("data", (chunk) => {
            totalBytes += chunk.length;
            if (totalBytes > effectiveMaxBytes) {
              finishReject(
                new MikrotikRestError(
                  "error",
                  "Resposta do roteador excedeu o limite de tamanho permitido.",
                  "CONNECTION_ERROR",
                ),
              );
              return;
            }
            chunks.push(chunk);
          });

          res.on("error", (err) => {
            finishReject(classifyTransportError(err, { timedOut, aborted }));
          });

          res.on("end", () => {
            if (settled) return;

            if (statusCode === 401 || statusCode === 403) {
              return finishReject(
                new MikrotikRestError(
                  "auth_failed",
                  `Falha de autenticação HTTP ${statusCode} no roteador MikroTik.`,
                  "AUTH_FAILED",
                  statusCode,
                ),
              );
            }

            if (statusCode === 408 || statusCode === 504) {
              return finishReject(
                new MikrotikRestError(
                  "timeout",
                  `Tempo limite HTTP ${statusCode} no roteador MikroTik.`,
                  "TIMEOUT",
                  statusCode,
                ),
              );
            }

            if (statusCode < 200 || statusCode >= 300) {
              return finishReject(
                new MikrotikRestError(
                  "error",
                  `Resposta HTTP ${statusCode} do roteador MikroTik.`,
                  "CONNECTION_ERROR",
                  statusCode,
                ),
              );
            }

            const rawText = Buffer.concat(chunks).toString("utf8").trim();
            if (!rawText) {
              return finishReject(
                new MikrotikRestError(
                  "error",
                  "Resposta JSON vazia inesperada do roteador MikroTik.",
                  "CONNECTION_ERROR",
                ),
              );
            }

            try {
              const parsed = JSON.parse(rawText);
              return finishResolve(parsed);
            } catch {
              return finishReject(
                new MikrotikRestError(
                  "error",
                  "Resposta JSON inválida do roteador MikroTik.",
                  "CONNECTION_ERROR",
                ),
              );
            }
          });
        });
      } catch (err) {
        return finishReject(classifyTransportError(err, { timedOut, aborted }));
      }

      req.on("error", (err) => {
        finishReject(classifyTransportError(err, { timedOut, aborted }));
      });

      req.on("socket", (socket) => {
        const dispatchAuthorizedRequest = () => {
          if (settled) return;
          if (!socket.authorized) {
            finishReject(
              new MikrotikRestError(
                "identity_mismatch",
                "Certificado TLS do roteador não autorizado.",
                "IDENTITY_MISMATCH",
              ),
            );
            return;
          }
          // Credentials are attached and transmitted only after TLS authentication succeeds.
          req.setHeader("authorization", authHeader);
          if (serializedBody !== null) {
            req.end(serializedBody);
          } else {
            req.end();
          }
        };

        if (socket.encrypted && socket.authorized) {
          dispatchAuthorizedRequest();
        } else {
          socket.once("secureConnect", dispatchAuthorizedRequest);
        }
      });
    });
  };
}
