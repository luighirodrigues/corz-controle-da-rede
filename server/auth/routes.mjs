import {
  hashPassword,
  verifyPassword,
  validateUser,
  publicUser,
  safeEqual,
  needsPasswordRehash,
  validPasswordHash,
} from "../auth.mjs";
import { createMfa } from "./mfa.mjs";
import { createChallenges, digest, token, invalid } from "./challenges.mjs";
import { createLimits, delayFailure } from "./rate-limit.mjs";
import { HttpError, badRequest } from "../errors.mjs";
import { createSecurityAudit } from "../security-audit.mjs";
let hashes = 0;
export function installAuthRoutes(api, { auth, config, db }) {
  const mfa = createMfa(config.mfaKey),
    challenges = createChallenges(db),
    limits = createLimits(db),
    audit = createSecurityAudit(db);
  const user = (id) => {
    const row = db.sql.prepare("SELECT * FROM users WHERE id=?").get(id);
    if (!row) throw invalid();
    return row;
  };
  const budget = (req, scope, subject) => {
    limits.check("ip", req.ip, 120);
    limits.check(scope, subject);
  };
  const failed = async (req, scope, subject, target) => {
    const count = limits.hit(scope, subject);
    limits.hit("ip", req.ip);
    audit(req, scope, "failure", target);
    // Persist the failure first, then wait outside transactions and hash slots.
    await delayFailure(count);
    throw invalid();
  };
  const verify = async (password, stored) => {
    if (hashes >= 4)
      throw new HttpError(429, "Servidor ocupado. Tente novamente.");
    hashes++;
    try {
      return await verifyPassword(
        password,
        validPasswordHash(stored)
          ? stored
          : "scrypt$32768$8$3$0123456789abcdef0123456789abcdef$" +
              "00".repeat(64),
      );
    } finally {
      hashes--;
    }
  };
  const revoke = (id) => {
    db.sql
      .prepare(
        "UPDATE users SET auth_version=auth_version+1,credentials_at=? WHERE id=?",
      )
      .run(Date.now(), id);
    auth.revoke(id);
    db.sql.prepare("DELETE FROM auth_challenges WHERE user_id=?").run(id);
  };
  const recovery = (id) => {
    db.sql.prepare("DELETE FROM recovery_codes WHERE user_id=?").run(id);
    return Array.from({ length: 10 }, () => {
      const value = token();
      db.sql
        .prepare("INSERT INTO recovery_codes VALUES(?,?)")
        .run(digest(value), id);
      return value;
    });
  };
  // Recheck both identity version and the requesting session after asynchronous work.
  const currentSession = (req, original) => {
    const row = user(original.id);
    if (
      row.status !== "active" ||
      row.auth_version !== original.auth_version ||
      row.password_hash !== original.password_hash ||
      !db.sql
        .prepare(
          "SELECT hash FROM sessions WHERE hash=? AND user_id=? AND auth_version=? AND expires_at>? AND activity_at>?",
        )
        .get(
          req.session.hash,
          row.id,
          row.auth_version,
          Date.now(),
          Date.now() - 30 * 60000,
        )
    )
      throw invalid();
    return row;
  };
  const identity = async (req, row, withMfa = false) => {
    budget(req, "reauth", row.id);
    if (
      typeof req.body?.password !== "string" ||
      req.body.password.length > 128 ||
      !(await verify(req.body.password, row.password_hash))
    )
      return failed(req, "reauth", row.id, row.id);
    let step = null;
    if (withMfa) {
      if (!row.mfa_secret) throw invalid();
      step = await mfa.step(mfa.open(row.mfa_secret, row.id), req.body?.code);
      if (step === null || step <= row.mfa_step)
        return failed(req, "reauth", row.id, row.id);
    }
    currentSession(req, row);
    return step;
  };
  const enroll = (row, purpose = "enroll") => {
    const data = mfa.create(row);
    return {
      challengeToken: challenges.issue(
        row,
        purpose,
        mfa.seal(data.secret, row.id),
      ),
      ...data,
      mfaRequired: true,
    };
  };
  const issueToken = (row, purpose) => {
    limits.check("token:" + purpose, row.id, 10);
    limits.hit("token:" + purpose, row.id);
    db.sql
      .prepare("DELETE FROM auth_challenges WHERE user_id=? AND purpose=?")
      .run(row.id, purpose);
    return challenges.issue(row, purpose, null, 30 * 60000);
  };
  api.get("/session", (req, res) => res.json(auth.session(req)));
  api.post("/setup", async (req, res) => {
    if (config.nodeEnv === "production")
      throw new HttpError(404, "Use o provisionamento local.");
    budget(req, "setup", req.ip);
    if (db.sql.prepare("SELECT COUNT(*) n FROM users").get().n)
      throw new HttpError(409, "A configuração inicial já foi concluída.");
    if (!safeEqual(req.body?.token, config.setupToken))
      return failed(req, "setup", req.ip);
    const data = validateUser({ ...req.body, role: "admin" }),
      passwordHash = await hashPassword(data.password);
    const row = db.tx(() => {
      if (db.sql.prepare("SELECT COUNT(*) n FROM users").get().n)
        throw new HttpError(409, "Configuração concluída.");
      return db.sql
        .prepare(
          "INSERT INTO users(name,username,password_hash,role,created_at) VALUES(?,?,?,?,?) RETURNING *",
        )
        .get(
          data.name,
          data.username,
          passwordHash,
          "admin",
          new Date().toISOString(),
        );
    });
    db.sql.prepare("UPDATE users SET status='active' WHERE id=?").run(row.id);
    audit(req, "bootstrap", "success", row.id);
    res.json(auth.issue(res, user(row.id)));
  });
  api.post("/login", async (req, res) => {
    const { username, password } = req.body ?? {};
    if (
      typeof username !== "string" ||
      typeof password !== "string" ||
      username.length > 64 ||
      password.length > 128
    )
      throw badRequest("Informe login e senha.");
    const pair = `${username.trim().toLowerCase()}:${req.ip}`;
    budget(req, "password", pair);
    limits.check("issue", req.ip, 120);
    const row = db.sql
      .prepare("SELECT * FROM users WHERE username=?")
      .get(username.trim().toLowerCase());
    const valid = await verify(password, row?.password_hash);
    if (
      !row ||
      !valid ||
      row.status !== "active" ||
      (row.mfa_enabled === 1 && !row.mfa_secret)
    )
      return failed(req, "password", pair, row?.id);
    const current = user(row.id);
    if (
      current.password_hash !== row.password_hash ||
      current.auth_version !== row.auth_version
    )
      throw invalid();
    limits.clear("password", pair);
    limits.check("issue-account", row.id, 60);
    limits.hit("issue-account", row.id);
    limits.hit("issue", req.ip);
    const upgraded = needsPasswordRehash(current.password_hash)
      ? await hashPassword(password)
      : null;
    const latest = user(row.id);
    if (
      latest.auth_version !== current.auth_version ||
      latest.status !== "active" ||
      latest.password_hash !== current.password_hash ||
      latest.mfa_enabled !== current.mfa_enabled
    )
      throw invalid();
    if (!current.mfa_enabled) {
      if (upgraded)
        db.sql
          .prepare("UPDATE users SET password_hash=? WHERE id=?")
          .run(upgraded, row.id);
      audit(req, "login", "success", row.id);
      return res.json(auth.issue(res, user(row.id)));
    }
    res.json({
      challengeToken: challenges.issue(
        current,
        "login",
        upgraded ? mfa.seal(upgraded, row.id) : null,
      ),
      mfaRequired: true,
    });
  });
  api.post("/auth/verify", async (req, res) => {
    const challenge = challenges.get(req.body?.challengeToken, "login"),
      row = user(challenge.user_id);
    budget(req, "mfa", row.id);
    const step = await mfa.step(
      mfa.open(row.mfa_secret, row.id),
      req.body?.code,
    );
    if (step === null || step <= row.mfa_step) {
      challenges.fail(challenge);
      return failed(req, "mfa", row.id, row.id);
    }
    const current = db.tx(() => {
      challenges.consume(challenges.get(req.body.challengeToken, "login"));
      if (
        !db.sql
          .prepare(
            "UPDATE users SET mfa_step=? WHERE id=? AND mfa_step<? AND status='active' AND auth_version=?",
          )
          .run(step, row.id, step, row.auth_version).changes
      )
        throw invalid();
      if (challenge.payload)
        db.sql
          .prepare("UPDATE users SET password_hash=? WHERE id=?")
          .run(mfa.open(challenge.payload, row.id), row.id);
      return user(row.id);
    });
    audit(req, "login", "success", row.id);
    res.json(auth.issue(res, current));
  });
  api.post("/auth/activate", async (req, res) => {
    const challenge = challenges.get(req.body?.token, "invite");
    budget(req, "activation", challenge.user_id);
    const row = user(challenge.user_id);
    const data = validateUser({ ...row, password: req.body?.password });
    const hash = await hashPassword(data.password);
    const result = db.tx(() => {
      challenges.consume(challenges.get(req.body.token, "invite"));
      revoke(row.id);
      db.sql
        .prepare(
          "UPDATE users SET password_hash=?,status=?,mfa_secret=NULL,mfa_step=-1 WHERE id=?",
        )
        .run(hash, row.mfa_enabled ? "pending" : "active", row.id);
      return row.mfa_enabled
        ? enroll(user(row.id))
        : auth.issue(res, user(row.id));
    });
    audit(req, "activation", "success", row.id);
    res.json(result);
  });
  api.post("/auth/enroll", async (req, res) => {
    const challenge = challenges.get(req.body?.challengeToken, "enroll");
    if (
      user(challenge.user_id).status !== "pending" ||
      !user(challenge.user_id).mfa_enabled
    )
      throw invalid();
    budget(req, "enrollment", challenge.user_id);
    const secret = mfa.open(challenge.payload, challenge.user_id),
      step = await mfa.step(secret, req.body?.code);
    if (step === null) {
      challenges.fail(challenge);
      return failed(req, "enrollment", challenge.user_id, challenge.user_id);
    }
    let codes;
    const row = db.tx(() => {
      challenges.consume(challenges.get(req.body.challengeToken, "enroll"));
      revoke(challenge.user_id);
      db.sql
        .prepare(
          "UPDATE users SET mfa_secret=?,mfa_step=?,mfa_enabled=1,status='active' WHERE id=?",
        )
        .run(mfa.seal(secret, challenge.user_id), step, challenge.user_id);
      codes = recovery(challenge.user_id);
      return user(challenge.user_id);
    });
    audit(req, "mfa.enrolled", "success", row.id);
    res.json({ ...auth.issue(res, row), recoveryCodes: codes });
  });
  api.post("/auth/recover", async (req, res) => {
    const { username, password, code } = req.body ?? {};
    if (
      typeof username !== "string" ||
      typeof password !== "string" ||
      typeof code !== "string" ||
      username.length > 64 ||
      password.length > 128 ||
      code.length > 128
    )
      throw invalid();
    const subject = `${username.toLowerCase()}:${req.ip}`;
    budget(req, "recovery-password", subject);
    const row = db.sql
      .prepare("SELECT * FROM users WHERE username=?")
      .get(username.toLowerCase());
    if (
      !(await verify(password, row?.password_hash)) ||
      !row ||
      row.status !== "active" ||
      !row.mfa_enabled ||
      !row.mfa_secret
    )
      return failed(req, "recovery-password", subject, row?.id);
    budget(req, "recovery", row.id);
    const result = db.tx(() => {
      const current = user(row.id);
      if (
        current.password_hash !== row.password_hash ||
        current.auth_version !== row.auth_version ||
        current.status !== "active"
      )
        throw invalid();
      if (
        !db.sql
          .prepare("DELETE FROM recovery_codes WHERE hash=? AND user_id=?")
          .run(digest(code), row.id).changes
      )
        return null;
      revoke(row.id);
      db.sql
        .prepare(
          "UPDATE users SET status='pending',mfa_secret=NULL,mfa_step=-1 WHERE id=?",
        )
        .run(row.id);
      db.sql.prepare("DELETE FROM recovery_codes WHERE user_id=?").run(row.id);
      return enroll(user(row.id));
    });
    if (!result) return failed(req, "recovery", row.id, row.id);
    audit(req, "recovery.started", "success", row.id);
    res.json(result);
  });
  api.post("/auth/reset", async (req, res) => {
    const challenge = challenges.get(req.body?.token, "reset");
    budget(req, "reset", challenge.user_id);
    const row = user(challenge.user_id);
    const data = validateUser({ ...row, password: req.body?.password });
    const hash = await hashPassword(data.password);
    db.tx(() => {
      challenges.consume(challenges.get(req.body.token, "reset"));
      revoke(row.id);
      db.sql
        .prepare("UPDATE users SET password_hash=? WHERE id=?")
        .run(hash, row.id);
    });
    audit(req, "password.reset", "success", row.id);
    res.json({ ok: true });
  });
  api.post("/logout", auth.requireUser, (req, res) => {
    audit(req, "session.logout");
    auth.logout(req, res);
    res.json({ ok: true });
  });
  api.post("/auth/reauth", auth.requireUser, async (req, res) => {
    const row = user(req.user.id);
    const step = await identity(req, row, !!row.mfa_enabled);
    db.tx(() => {
      currentSession(req, row);
      if (
        row.mfa_enabled &&
        !db.sql
          .prepare(
            "UPDATE users SET mfa_step=? WHERE id=? AND mfa_step<? AND auth_version=?",
          )
          .run(step, row.id, step, row.auth_version).changes
      )
        throw invalid();
      db.sql
        .prepare("UPDATE sessions SET strong_at=? WHERE hash=?")
        .run(Date.now(), req.session.hash);
    });
    audit(req, "reauth");
    res.json({ ok: true });
  });
  api.post("/auth/mfa/enable", auth.requireUser, async (req, res) => {
    const row = user(req.user.id);
    if (row.mfa_enabled) throw badRequest("MFA já está ativado.");
    await identity(req, row);
    const result = db.tx(() => {
      currentSession(req, row);
      db.sql
        .prepare(
          "DELETE FROM auth_challenges WHERE user_id=? AND purpose='mfa-enable'",
        )
        .run(row.id);
      return enroll(row, "mfa-enable");
    });
    audit(req, "mfa.enable.started", "success", row.id);
    res.json(result);
  });
  api.post("/auth/mfa/cancel", auth.requireUser, (req, res) => {
    db.sql
      .prepare(
        "DELETE FROM auth_challenges WHERE user_id=? AND purpose='mfa-enable'",
      )
      .run(req.user.id);
    res.json({ ok: true });
  });
  api.post("/auth/mfa/confirm", auth.requireUser, async (req, res) => {
    const challenge = challenges.get(req.body?.challengeToken, "mfa-enable"),
      row = user(req.user.id);
    if (challenge.user_id !== row.id || row.mfa_enabled) throw invalid();
    budget(req, "enrollment", row.id);
    const secret = mfa.open(challenge.payload, row.id),
      step = await mfa.step(secret, req.body?.code);
    if (step === null) {
      challenges.fail(challenge);
      return failed(req, "enrollment", row.id, row.id);
    }
    let codes;
    const current = db.tx(() => {
      currentSession(req, row);
      challenges.consume(challenges.get(req.body.challengeToken, "mfa-enable"));
      revoke(row.id);
      db.sql
        .prepare(
          "UPDATE users SET mfa_enabled=1,mfa_secret=?,mfa_step=? WHERE id=?",
        )
        .run(mfa.seal(secret, row.id), step, row.id);
      codes = recovery(row.id);
      return user(row.id);
    });
    audit(req, "mfa.enabled", "success", row.id);
    res.json({ ...auth.issue(res, current), recoveryCodes: codes });
  });
  api.post("/auth/mfa/disable", auth.requireUser, async (req, res) => {
    const row = user(req.user.id);
    if (!row.mfa_enabled) throw badRequest("MFA já está desativado.");
    const step = await identity(req, row, true);
    db.tx(() => {
      const current = currentSession(req, row);
      if (step <= current.mfa_step) throw invalid();
      revoke(row.id);
      db.sql
        .prepare(
          "UPDATE users SET mfa_enabled=0,mfa_secret=NULL,mfa_step=-1 WHERE id=?",
        )
        .run(row.id);
      db.sql.prepare("DELETE FROM recovery_codes WHERE user_id=?").run(row.id);
    });
    audit(req, "mfa.disabled", "success", row.id);
    auth.logout(req, res);
    res.json({ ok: true });
  });
  api.post("/auth/activity", auth.requireUser, (req, res) => {
    limits.check("activity", req.user.id, 60);
    limits.hit("activity", req.user.id);
    db.sql
      .prepare("UPDATE sessions SET activity_at=? WHERE hash=?")
      .run(Date.now(), req.session.hash);
    res.json({ ok: true });
  });
  api.post(
    "/auth/logout-all",
    auth.requireUser,
    auth.requireStrong,
    (req, res) => {
      revoke(req.user.id);
      audit(req, "session.revoke-all");
      res.json({ ok: true });
    },
  );
  api.get("/auth/sessions", auth.requireAdmin, (req, res) =>
    res.json({
      items: db.sql
        .prepare(
          "SELECT user_id,created_at,activity_at,expires_at FROM sessions",
        )
        .all(),
    }),
  );
  api.post(
    "/auth/recovery-codes",
    auth.requireUser,
    auth.requireStrong,
    (req, res) => {
      if (!user(req.user.id).mfa_enabled)
        throw badRequest("Ative MFA para gerar códigos de recuperação.");
      const codes = db.tx(() => recovery(req.user.id));
      audit(req, "recovery.regenerated");
      res.json({ recoveryCodes: codes });
    },
  );
  api.post(
    "/auth/change-password",
    auth.requireUser,
    auth.requireStrong,
    async (req, res) => {
      const row = user(req.user.id);
      const data = validateUser({ ...row, password: req.body?.password }),
        hash = await hashPassword(data.password);
      db.tx(() => {
        const current = user(row.id);
        if (
          current.auth_version !== row.auth_version ||
          !db.sql
            .prepare(
              "SELECT hash FROM sessions WHERE hash=? AND auth_version=?",
            )
            .get(req.session.hash, row.auth_version)
        )
          throw invalid();
        revoke(row.id);
        db.sql
          .prepare("UPDATE users SET password_hash=? WHERE id=?")
          .run(hash, row.id);
      });
      audit(req, "password.changed");
      res.json({ ok: true });
    },
  );
  api.post(
    "/auth/change-mfa",
    auth.requireUser,
    auth.requireStrong,
    (req, res) => {
      if (!user(req.user.id).mfa_enabled)
        throw badRequest("MFA não está ativado.");
      const result = db.tx(() => {
        revoke(req.user.id);
        db.sql
          .prepare(
            "UPDATE users SET status='pending',mfa_secret=NULL,mfa_step=-1 WHERE id=?",
          )
          .run(req.user.id);
        return enroll(user(req.user.id));
      });
      audit(req, "mfa.change");
      auth.logout(req, res);
      res.json(result);
    },
  );
  api.get("/security-audit", auth.requireAdmin, (_req, res) =>
    res.json({
      items: db.sql
        .prepare("SELECT * FROM security_audit ORDER BY id DESC LIMIT 100")
        .all(),
    }),
  );
  const guard = [auth.requireAdmin, auth.requireStrong];
  const lastAdmin = (current, nextRole, nextStatus) => {
    if (
      current.role === "admin" &&
      current.status === "active" &&
      (nextRole !== "admin" || nextStatus !== "active") &&
      db.sql
        .prepare(
          "SELECT COUNT(*) n FROM users WHERE role='admin' AND status='active'",
        )
        .get().n <= 1
    )
      throw new HttpError(409, "Mantenha pelo menos um administrador ativo.");
  };
  api.get("/users", auth.requireAdmin, (_req, res) =>
    res.json({
      items: db.sql
        .prepare(
          "SELECT id,name,username,role,status,created_at AS createdAt FROM users ORDER BY id",
        )
        .all(),
    }),
  );
  api.post("/users", ...guard, (req, res) => {
    const data = validateUser(req.body, { passwordRequired: false });
    if (data.password)
      throw badRequest("Use convite, sem senha definida pelo administrador.");
    const row = db.sql
      .prepare(
        "INSERT INTO users(name,username,password_hash,role,created_at) VALUES(?,?,?,?,?) RETURNING *",
      )
      .get(
        data.name,
        data.username,
        "pending",
        data.role,
        new Date().toISOString(),
      );
    audit(req, "account.created", "success", row.id);
    res
      .status(201)
      .json({ user: publicUser(row), token: issueToken(row, "invite") });
  });
  api.post("/users/:id/invite", ...guard, (req, res) => {
    const row = user(Number(req.params.id));
    if (row.status !== "pending") throw badRequest("Conta já ativada.");
    res.json({ token: issueToken(row, "invite") });
    audit(req, "invite.issued", "success", row.id);
  });
  api.post("/users/:id/reset", ...guard, (req, res) => {
    const row = user(Number(req.params.id));
    res.json({ token: issueToken(row, "reset") });
    audit(req, "reset.issued", "success", row.id);
  });
  api.post("/users/:id/revoke", ...guard, (req, res) => {
    const row = user(Number(req.params.id));
    revoke(row.id);
    audit(req, "session.revoked", "success", row.id);
    res.json({ ok: true });
  });
  api.patch("/users/:id", ...guard, (req, res) => {
    if (
      Object.hasOwn(req.body ?? {}, "mfaEnabled") ||
      Object.hasOwn(req.body ?? {}, "mfa_enabled")
    )
      throw badRequest("Use os controles de MFA da própria conta.");
    const data = validateUser(req.body, { passwordRequired: false });
    if (data.password) throw badRequest("Use o fluxo de reset de senha.");
    const status = req.body.status ?? user(Number(req.params.id)).status;
    if (
      !["pending", "active", "disabled"].includes(status) ||
      (status === "active" &&
        (user(Number(req.params.id)).status === "pending" ||
          (user(Number(req.params.id)).mfa_enabled &&
            !user(Number(req.params.id)).mfa_secret)))
    )
      throw badRequest("Estado inválido.");
    const row = db.tx(() => {
      const current = user(Number(req.params.id));
      lastAdmin(current, data.role, status);
      db.sql
        .prepare(
          "UPDATE users SET name=?,username=?,role=?,status=? WHERE id=?",
        )
        .run(data.name, data.username, data.role, status, current.id);
      if (current.role !== data.role || current.status !== status)
        revoke(current.id);
      return user(current.id);
    });
    audit(req, "account.changed", "success", row.id);
    res.json({ user: publicUser(row) });
  });
  api.delete("/users/:id", ...guard, (req, res) => {
    db.tx(() => {
      const row = user(Number(req.params.id));
      if (row.id === req.user.id)
        throw new HttpError(409, "Não é permitido excluir a própria conta.");
      lastAdmin(row, "deleted", "disabled");
      db.sql.prepare("DELETE FROM users WHERE id=?").run(row.id);
      audit(req, "account.deleted", "success", row.id);
    });
    res.json({ ok: true });
  });
  return { audit };
}
