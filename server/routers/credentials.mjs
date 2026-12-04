import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";

const ENVELOPE_VERSION = "v1";

function assertRouterId(routerId) {
  if (!Number.isSafeInteger(routerId) || routerId < 1 || routerId > 2147483647) {
    throw new Error("Identificador de roteador inválido para o cofre.");
  }
}

export function createRouterVault(keyBase64) {
  if (typeof keyBase64 !== "string" || !keyBase64.trim()) {
    throw new Error("Cofre de credenciais de roteadores não configurado.");
  }
  const key = Buffer.from(keyBase64.trim(), "base64");
  if (key.length !== 32) {
    throw new Error("Cofre de credenciais de roteadores exige chave AES-256 (32 bytes).");
  }

  const seal = (secret, routerId) => {
    assertRouterId(routerId);
    if (typeof secret !== "string" || secret.length === 0 || secret.length > 512) {
      throw new Error("Credencial de roteador inválida.");
    }
    const nonce = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", key, nonce);
    cipher.setAAD(Buffer.from(`corz:router-cred:${ENVELOPE_VERSION}:${routerId}`));
    const ciphertext = Buffer.concat([cipher.update(secret, "utf8"), cipher.final()]);
    const tag = cipher.getAuthTag();
    return [
      ENVELOPE_VERSION,
      nonce.toString("base64"),
      tag.toString("base64"),
      ciphertext.toString("base64"),
    ].join(".");
  };

  const open = (envelope, routerId) => {
    assertRouterId(routerId);
    if (typeof envelope !== "string" || !envelope) {
      throw new Error("Credencial cifrada inválida.");
    }
    const parts = envelope.split(".");
    if (parts.length !== 4 || parts[0] !== ENVELOPE_VERSION) {
      throw new Error("Envelope de credencial inválido.");
    }
    const nonce = Buffer.from(parts[1], "base64");
    const tag = Buffer.from(parts[2], "base64");
    const data = Buffer.from(parts[3], "base64");
    if (nonce.length !== 12 || tag.length !== 16 || data.length === 0) {
      throw new Error("Envelope de credencial corrompido.");
    }
    const decipher = createDecipheriv("aes-256-gcm", key, nonce);
    decipher.setAAD(Buffer.from(`corz:router-cred:${ENVELOPE_VERSION}:${routerId}`));
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(data), decipher.final()]).toString("utf8");
  };

  return { seal, open };
}
