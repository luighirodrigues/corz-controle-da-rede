import {
  randomBytes,
  scrypt as scryptCallback,
  timingSafeEqual,
} from "node:crypto";
import { promisify } from "node:util";
import { HttpError, badRequest } from "./errors.mjs";
import { digest, token } from "./auth/challenges.mjs";
import { isCommonPassword } from "./auth/common-passwords.mjs";
import { authorize } from "./authorization.mjs";
const scrypt = promisify(scryptCallback),
  params = { N: 32768, r: 8, p: 3, maxmem: 64 * 1024 * 1024 };
let inFlight = 0;
async function derive(password, salt, p = params.p) {
  if (inFlight >= 4)
    throw new HttpError(429, "Servidor ocupado. Tente novamente.");
  inFlight++;
  try {
    return await scrypt(password, salt, 64, { ...params, p });
  } finally {
    inFlight--;
  }
}
export const publicUser = (row) =>
  row
    ? {
        id: row.id,
        name: row.name,
        username: row.username,
        role: row.role,
        mfaEnabled: row.mfa_enabled === 1,
      }
    : null;
export function safeEqual(a, b) {
  const left = Buffer.from(String(a ?? "")),
    right = Buffer.from(String(b ?? ""));
  return left.length === right.length && timingSafeEqual(left, right);
}
export async function hashPassword(password) {
  const salt = randomBytes(16).toString("hex");
  const hash = await derive(password, salt);
  return `scrypt$32768$8$3$${salt}$${hash.toString("hex")}`;
}
export const needsPasswordRehash = (stored) =>
  !stored?.startsWith("scrypt$32768$8$3$");
export const validPasswordHash = (stored) =>
  /^scrypt\$32768\$8\$[13]\$[a-f0-9]{32}\$[a-f0-9]{128}$/.test(stored ?? "");
export async function verifyPassword(password, stored) {
  try {
    if (!validPasswordHash(stored)) return false;
    const [kind, n, r, p, salt, hash] = stored.split("$");
    if (
      kind !== "scrypt" ||
      n !== "32768" ||
      r !== "8" ||
      !["1", "3"].includes(p)
    )
      return false;
    const actual = await derive(password, salt, Number(p));
    return safeEqual(actual.toString("hex"), hash);
  } catch (error) {
    if (error.status === 429) throw error;
    return false;
  }
}
export function validateUser(body, { passwordRequired = true } = {}) {
  if (!body || typeof body !== "object" || Array.isArray(body))
    throw badRequest("Dados de usuário inválidos.");
  const name = typeof body.name === "string" ? body.name.trim() : "";
  const username =
    typeof body.username === "string" ? body.username.trim().toLowerCase() : "";
  if (
    name.length < 2 ||
    name.length > 100 ||
    /[\x00-\x1f]/.test(name) ||
    !/^[a-z0-9._-]{3,64}$/.test(username)
  )
    throw badRequest(
      "Informe nome e login válidos (3 a 64 caracteres no login).",
    );
  if (!["admin", "viewer"].includes(body.role))
    throw badRequest("Perfil inválido.");
  const password = body.password;
  if (
    (passwordRequired || password) &&
    (typeof password !== "string" ||
      password.length < 15 ||
      password.length > 128 ||
      isCommonPassword(password))
  )
    throw badRequest(
      "A senha deve ter entre 15 e 128 caracteres e não ser comum.",
    );
  if (password !== undefined && typeof password !== "string")
    throw badRequest("Senha inválida.");
  return { name, username, role: body.role, password };
}
export function createAuth({ db, config }) {
  const sessionMs = 8 * 3600000,
    name =
      config.nodeEnv === "production" ? "__Host-corz_session" : "corz_session";
  const cookie = (res, value, maxAge = sessionMs) =>
    res.cookie(name, value, {
      httpOnly: true,
      sameSite: "strict",
      secure: config.cookieSecure,
      path: "/",
      maxAge,
    });
  const issue = (res, user) => {
    if (
      user.status !== "active" ||
      (user.mfa_enabled === 1 && !user.mfa_secret)
    )
      throw new HttpError(401, "MFA obrigatório.");
    const value = token(),
      csrf = token(),
      now = Date.now();
    db.sql
      .prepare(
        "INSERT INTO sessions(hash,user_id,csrf,expires_at,created_at,activity_at,strong_at,auth_version) VALUES(?,?,?,?,?,?,?,?)",
      )
      .run(
        digest(value),
        user.id,
        csrf,
        now + sessionMs,
        now,
        now,
        now,
        user.auth_version,
      );
    cookie(res, value);
    return { user: publicUser(user), csrfToken: csrf, setupRequired: false };
  };
  const middleware = (req, _res, next) => {
    const raw = req.headers.cookie
      ?.split(";")
      .map((x) => x.trim())
      .find((x) => x.startsWith(`${name}=`))
      ?.slice(name.length + 1);
    if (raw && /^[\w-]{43}$/.test(raw)) {
      const row = db.sql
        .prepare(
          "SELECT u.*,s.csrf,s.hash AS session_hash,s.strong_at FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.hash=? AND s.expires_at>? AND s.activity_at>? AND s.auth_version=u.auth_version AND u.status='active' AND (u.mfa_enabled=0 OR u.mfa_secret IS NOT NULL)",
        )
        .get(digest(raw), Date.now(), Date.now() - 30 * 60000);
      if (row) {
        req.user = publicUser(row);
        req.session = {
          csrf: row.csrf,
          hash: row.session_hash,
          strongAt: row.strong_at,
        };
      }
    }
    next();
  };
  const requireUser = (req, _res, next) =>
    req.user ? next() : next(new HttpError(401, "Entre para continuar."));
  const requireAdmin = authorize("accounts.manage");
  return {
    issue,
    middleware,
    requireUser,
    requireAdmin,
    requireStrong(req, _res, next) {
      return req.session && req.session.strongAt > Date.now() - 5 * 60000
        ? next()
        : next(new HttpError(403, "Reautentique para continuar."));
    },
    session(req) {
      return {
        user: req.user ?? null,
        csrfToken: req.session?.csrf ?? null,
        setupRequired:
          db.sql.prepare("SELECT COUNT(*) n FROM users").get().n === 0,
      };
    },
    logout(req, res) {
      if (req.session)
        db.sql
          .prepare("DELETE FROM sessions WHERE hash=?")
          .run(req.session.hash);
      cookie(res, "", 0);
    },
    revoke(id) {
      db.sql.prepare("DELETE FROM sessions WHERE user_id=?").run(id);
    },
  };
}
