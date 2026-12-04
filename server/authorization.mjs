import { HttpError } from "./errors.mjs";
export const permissions = Object.freeze({
  admin: new Set([
    "network.read",
    "network.write",
    "accounts.manage",
    "audit.read",
    "sessions.read",
  ]),
  viewer: new Set(["network.read"]),
  company_member: new Set(),
});
export const authorize = (capability) => (req, _res, next) =>
  permissions[req.user?.role]?.has(capability)
    ? next()
    : next(new HttpError(req.user ? 403 : 401, "Acesso não autorizado."));
