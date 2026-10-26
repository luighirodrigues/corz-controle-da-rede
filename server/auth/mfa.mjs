import { randomBytes, createCipheriv, createDecipheriv } from "node:crypto";
import { generateSecret, generateURI, verify } from "otplib";
export function createMfa(key) {
  const bytes = Buffer.from(key ?? "", "base64");
  if (bytes.length !== 32)
    throw new Error("Configure MFA_KEY_FILE com chave base64 de 32 bytes.");
  const seal = (secret, id) => {
    const nonce = randomBytes(12),
      cipher = createCipheriv("aes-256-gcm", bytes, nonce);
    cipher.setAAD(Buffer.from(`corz:mfa:v1:${id}`));
    const data = Buffer.concat([cipher.update(secret, "utf8"), cipher.final()]);
    return [
      "v1",
      nonce.toString("base64"),
      cipher.getAuthTag().toString("base64"),
      data.toString("base64"),
    ].join(".");
  };
  const open = (value, id) => {
    const [version, nonce, tag, data] = value.split(".");
    if (version !== "v1") throw new Error("Chave MFA inválida.");
    const cipher = createDecipheriv(
      "aes-256-gcm",
      bytes,
      Buffer.from(nonce, "base64"),
    );
    cipher.setAAD(Buffer.from(`corz:mfa:v1:${id}`));
    cipher.setAuthTag(Buffer.from(tag, "base64"));
    return Buffer.concat([
      cipher.update(Buffer.from(data, "base64")),
      cipher.final(),
    ]).toString("utf8");
  };
  return {
    seal,
    open,
    create(user) {
      const secret = generateSecret();
      return {
        secret,
        uri: generateURI({ issuer: "Corz", label: user.username, secret }),
      };
    },
    async step(secret, code) {
      if (typeof code !== "string" || !/^\d{6}$/.test(code)) return null;
      const result = await verify({ secret, token: code, epochTolerance: 30 });
      return result.valid ? result.timeStep : null;
    },
  };
}
