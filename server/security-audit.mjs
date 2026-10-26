import { randomUUID } from "node:crypto";
export function createSecurityAudit(db) {
  return (req, action, result = "success", target = null) => {
    db.sql
      .prepare("DELETE FROM security_audit WHERE at<?")
      .run(Date.now() - 90 * 86400000);
    db.sql
      .prepare(
        "INSERT INTO security_audit(at,actor,target,action,result,ip,request_id) VALUES(?,?,?,?,?,?,?)",
      )
      .run(
        Date.now(),
        req.user?.id ?? null,
        target,
        action,
        result,
        req.ip ?? "local",
        req.requestId ?? randomUUID(),
      );
  };
}
