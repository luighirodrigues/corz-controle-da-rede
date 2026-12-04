import { randomUUID } from "node:crypto";
export function createSecurityAudit(db) {
  return async (req, action, result = "success", target = null, client = null) => {
    const exec = client ?? db;
    await exec.query("DELETE FROM security_audit WHERE at<$1", [
      Date.now() - 90 * 86400000,
    ]);
    await exec.query(
      "INSERT INTO security_audit(at,actor,target,action,result,ip,request_id) VALUES($1,$2,$3,$4,$5,$6,$7)",
      [
        Date.now(),
        req.user?.id ?? null,
        target,
        action,
        result,
        req.ip ?? "local",
        req.requestId ?? randomUUID(),
      ],
    );
  };
}
