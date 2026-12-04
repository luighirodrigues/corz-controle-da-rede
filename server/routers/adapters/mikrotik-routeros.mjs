import { createHash, timingSafeEqual } from "node:crypto";
import { HttpError } from "../../errors.mjs";

export function buildHttpsTrustOptions(profile) {
  if (!profile || typeof profile !== "object" || Array.isArray(profile)) {
    throw new Error("Perfil de confiança HTTPS inválido.");
  }
  if (profile.rejectUnauthorized === false) {
    throw new Error("Desabilitar validação de certificado HTTPS é proibido.");
  }
  const hasCa = typeof profile.caPem === "string" && profile.caPem.includes("BEGIN CERTIFICATE");
  const pins = Array.isArray(profile.sha256Pins) ? profile.sha256Pins : [];
  if (!hasCa && pins.length === 0) {
    throw new Error("Perfil de confiança HTTPS exige CA ou pin SHA-256 explícito.");
  }
  const normalizedPins = pins.map((pin) => {
    if (typeof pin !== "string") throw new Error("Pin SHA-256 HTTPS inválido.");
    const clean = pin.trim().replace(/=+$/, "");
    if (!/^SHA256:[A-Za-z0-9+/]{43}$/.test(clean)) {
      throw new Error("Pin SHA-256 HTTPS exige formato SHA256:<base64>.");
    }
    return clean;
  });

  const minVersion = profile.minVersion ?? "TLSv1.2";
  if (!["TLSv1.2", "TLSv1.3"].includes(minVersion)) {
    throw new Error("Versão mínima TLS inválida no perfil HTTPS.");
  }

  return {
    rejectUnauthorized: true,
    minVersion,
    ...(hasCa ? { ca: profile.caPem } : {}),
    ...(typeof profile.serverName === "string" && profile.serverName
      ? { servername: profile.serverName }
      : {}),
    ...(normalizedPins.length > 0
      ? {
          verifySpki(derCert) {
            const actual = `SHA256:${createHash("sha256").update(derCert).digest("base64").replace(/=+$/, "")}`;
            const left = Buffer.from(actual);
            return normalizedPins.some((p) => {
              const right = Buffer.from(p);
              return left.length === right.length && timingSafeEqual(left, right);
            });
          },
        }
      : {}),
  };
}

export function createMikrotikRouterOsAdapter() {
  return {
    brand: "mikrotik",
    supportedActions() {
      return [];
    },
    async testConnection({ trust }) {
      // Even before bench verification, validate trust profile fail-closed if HTTPS.
      if (trust?.httpsTrustProfile) {
        buildHttpsTrustOptions(trust.httpsTrustProfile);
      }
      return {
        status: "unsupported_version",
        firmware: null,
        identity: null,
        observedState: null,
      };
    },
    async open() {
      throw new HttpError(
        501,
        "Integração MikroTik ainda não homologada neste ambiente.",
      );
    },
  };
}
