import {
  hashPassword,
  verifyPassword,
  validateUser,
  publicUser,
  safeEqual,
  needsPasswordRehash,
  validPasswordHash,
  normalizeUsername,
} from "../auth.mjs";
import { createMfa } from "./mfa.mjs";
import { createChallenges, digest, token, invalid } from "./challenges.mjs";
import { createLimits, delayFailure } from "./rate-limit.mjs";
import { lockAdminMutations, lockInitialAdmin } from "./locks.mjs";
import { HttpError, badRequest } from "../errors.mjs";
import { createSecurityAudit } from "../security-audit.mjs";
let hashes = 0;
export function installAuthRoutes(api, { auth, config, db }) {
  const mfa = createMfa(config.mfaKey),
    challenges = createChallenges(db),
    limits = createLimits(db),
    audit = createSecurityAudit(db);
  const user = async (id, client = null) => {
    const {
      rows: [row],
    } = await (client ?? db).query("SELECT * FROM users WHERE id=$1", [id]);
    if (!row) throw invalid();
    return row;
  };
  const budget = async (req, scope, subject) => {
    await limits.check("ip", req.ip, 120);
    await limits.check(scope, subject);
  };
  const failed = async (req, scope, subject, target) => {
    const count = await limits.hit(scope, subject);
    await limits.hit("ip", req.ip);
    await audit(req, scope, "failure", target);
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
  // Runs inside the caller's transaction when supplied, so version bump,
  // session removal and challenge removal commit together.
  const revoke = async (id, client = null) => {
    const exec = client ?? db;
    await exec.query(
      "UPDATE users SET auth_version=auth_version+1,credentials_at=$1 WHERE id=$2",
      [Date.now(), id],
    );
    await exec.query("DELETE FROM sessions WHERE user_id=$1", [id]);
    await exec.query("DELETE FROM auth_challenges WHERE user_id=$1", [id]);
  };
  const recovery = async (id, client = null) => {
    const exec = client ?? db;
    await exec.query("DELETE FROM recovery_codes WHERE user_id=$1", [id]);
    const codes = [];
    for (let index = 0; index < 10; index++) {
      const value = token();
      await exec.query("INSERT INTO recovery_codes(hash,user_id) VALUES($1,$2)", [
        digest(value),
        id,
      ]);
      codes.push(value);
    }
    return codes;
  };
  // Recheck both identity version and the requesting session after asynchronous work.
  const currentSession = async (req, original, client = null) => {
    const row = await user(original.id, client);
    const { rowCount } = await (client ?? db).query(
      "SELECT 1 FROM sessions WHERE hash=$1 AND user_id=$2 AND auth_version=$3 AND expires_at>$4 AND activity_at>$5",
      [
        req.session.hash,
        row.id,
        row.auth_version,
        Date.now(),
        Date.now() - 30 * 60000,
      ],
    );
    if (
      row.status !== "active" ||
      row.auth_version !== original.auth_version ||
      row.password_hash !== original.password_hash ||
      !rowCount
    )
      throw invalid();
    return row;
  };
  const identity = async (req, row, withMfa = false) => {
    await budget(req, "reauth", row.id);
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
    await currentSession(req, row);
    return step;
  };
  const enroll = async (row, purpose = "enroll", client = null) => {
    const data = mfa.create(row);
    return {
      challengeToken: await challenges.issue(
        row,
        purpose,
        mfa.seal(data.secret, row.id),
        undefined,
        client,
      ),
      ...data,
      mfaRequired: true,
    };
  };
  const issueToken = async (row, purpose) => {
    await limits.check("token:" + purpose, row.id, 10);
    await limits.hit("token:" + purpose, row.id);
    await db.query(
      "DELETE FROM auth_challenges WHERE user_id=$1 AND purpose=$2",
      [row.id, purpose],
    );
    return challenges.issue(row, purpose, null, 30 * 60000);
  };
  const lockUser = (client, id) =>
    client.query("SELECT * FROM users WHERE id=$1 FOR UPDATE", [id]);
  const hasActiveCompanyMembership = async (client, id) => {
    const { rows } = await client.query(
      `SELECT m.company_id
       FROM company_memberships m
       JOIN companies c ON c.id = m.company_id
       WHERE m.user_id=$1 AND c.active=true
       FOR SHARE`,
      [id],
    );
    return rows.length > 0;
  };
  const parseCompanyInviteScope = (body) => {
    const hasCompanyId =
      body?.companyId !== undefined &&
      body?.companyId !== null &&
      body?.companyId !== "";
    const hasCompanyRole =
      body?.companyRole !== undefined &&
      body?.companyRole !== null &&
      body?.companyRole !== "";
    if (body?.role !== "company_member") {
      if (hasCompanyId || hasCompanyRole) {
        throw badRequest("Escopo de empresa só se aplica a membros de empresa.");
      }
      return null;
    }
    let companyId;
    if (typeof body.companyId === "number") {
      companyId = body.companyId;
    } else if (
      typeof body.companyId === "string" &&
      /^[0-9]+$/.test(body.companyId)
    ) {
      companyId = Number(body.companyId);
    } else {
      throw badRequest("Informe uma empresa ativa válida.");
    }
    if (!Number.isSafeInteger(companyId) || companyId < 1 || companyId > 2147483647) {
      throw badRequest("Informe uma empresa ativa válida.");
    }
    if (!["viewer", "operator"].includes(body.companyRole)) {
      throw badRequest("Informe o perfil na empresa (viewer ou operator).");
    }
    return { companyId, companyRole: body.companyRole };
  };
  // Mutating user routes bind the id to an integer column. Reject malformed and
  // out-of-range values before the driver turns them into a 22P02 database
  // error; the historical response for an unknown id remains 401.
  const userId = (value) => {
    if (typeof value !== "string" || !/^[0-9]+$/.test(value)) throw invalid();
    const id = Number(value);
    if (!Number.isSafeInteger(id) || id < 1 || id > 2147483647) throw invalid();
    return id;
  };
  api.get("/session", async (req, res) =>
    res.json(await auth.session(req)),
  );
  api.post("/setup", async (req, res) => {
    if (config.nodeEnv === "production")
      throw new HttpError(404, "Use o provisionamento local.");
    await budget(req, "setup", req.ip);
    const {
      rows: [{ n }],
    } = await db.query("SELECT COUNT(*)::int n FROM users");
    if (n) throw new HttpError(409, "A configuração inicial já foi concluída.");
    if (!safeEqual(req.body?.token, config.setupToken))
      return failed(req, "setup", req.ip);
    const data = validateUser({ ...req.body, role: "admin" }),
      passwordHash = await hashPassword(data.password);
    const row = await db.transaction(async (client) => {
      // Same advisory key as scripts/bootstrap-admin.mjs.
      await lockInitialAdmin(client);
      const {
        rows: [current],
      } = await client.query("SELECT COUNT(*)::int n FROM users");
      if (current.n) throw new HttpError(409, "Configuração concluída.");
      const {
        rows: [created],
      } = await client.query(
        "INSERT INTO users(name,username,password_hash,role,created_at) VALUES($1,$2,$3,$4,$5) RETURNING *",
        [data.name, data.username, passwordHash, "admin", new Date().toISOString()],
      );
      const {
        rows: [active],
      } = await client.query(
        "UPDATE users SET status='active' WHERE id=$1 RETURNING *",
        [created.id],
      );
      return active;
    });
    await audit(req, "bootstrap", "success", row.id);
    res.json(await auth.issue(res, row));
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
    const canonical = normalizeUsername(username);
    const pair = `${canonical}:${req.ip}`;
    await budget(req, "password", pair);
    await limits.check("issue", req.ip, 120);
    const {
      rows: [row],
    } = await db.query("SELECT * FROM users WHERE lower(username)=$1", [
      canonical,
    ]);
    const valid = await verify(password, row?.password_hash);
    if (
      !row ||
      !valid ||
      row.status !== "active" ||
      (row.mfa_enabled === 1 && !row.mfa_secret)
    )
      return failed(req, "password", pair, row?.id);
    const current = await user(row.id);
    if (
      current.password_hash !== row.password_hash ||
      current.auth_version !== row.auth_version
    )
      throw invalid();
    await limits.clear("password", pair);
    await limits.check("issue-account", row.id, 60);
    await limits.hit("issue-account", row.id);
    await limits.hit("issue", req.ip);
    const upgraded = needsPasswordRehash(current.password_hash)
      ? await hashPassword(password)
      : null;
    const latest = await user(row.id);
    if (
      latest.auth_version !== current.auth_version ||
      latest.status !== "active" ||
      latest.password_hash !== current.password_hash ||
      latest.mfa_enabled !== current.mfa_enabled
    )
      throw invalid();
    if (!latest.mfa_enabled) {
      if (upgraded)
        await db.query("UPDATE users SET password_hash=$1 WHERE id=$2", [
          upgraded,
          row.id,
        ]);
      await audit(req, "login", "success", row.id);
      return res.json(await auth.issue(res, await user(row.id)));
    }
    res.json({
      challengeToken: await challenges.issue(
        latest,
        "login",
        upgraded ? mfa.seal(upgraded, row.id) : null,
      ),
      mfaRequired: true,
    });
  });
  api.post("/auth/verify", async (req, res) => {
    const challenge = await challenges.get(req.body?.challengeToken, "login"),
      row = await user(challenge.user_id);
    await budget(req, "mfa", row.id);
    const step = await mfa.step(
      mfa.open(row.mfa_secret, row.id),
      req.body?.code,
    );
    if (step === null || step <= row.mfa_step) {
      await challenges.fail(challenge);
      return failed(req, "mfa", row.id, row.id);
    }
    const current = await db.transaction(async (client) => {
      await lockUser(client, row.id);
      const fresh = await challenges.get(
        req.body.challengeToken,
        "login",
        client,
      );
      await challenges.consume(fresh, client);
      const { rowCount } = await client.query(
        "UPDATE users SET mfa_step=$1 WHERE id=$2 AND mfa_step<$1 AND status='active' AND auth_version=$3",
        [step, row.id, row.auth_version],
      );
      if (!rowCount) throw invalid();
      if (challenge.payload)
        await client.query("UPDATE users SET password_hash=$1 WHERE id=$2", [
          mfa.open(challenge.payload, row.id),
          row.id,
        ]);
      return user(row.id, client);
    });
    await audit(req, "login", "success", row.id);
    res.json(await auth.issue(res, current));
  });
  api.post("/auth/activate", async (req, res) => {
    const challenge = await challenges.get(req.body?.token, "invite");
    await budget(req, "activation", challenge.user_id);
    const row = await user(challenge.user_id);
    const data = validateUser({
      name: row.name,
      username: row.username,
      role: row.role,
      password: req.body?.password,
    });
    const hash = await hashPassword(data.password);
    const outcome = await db.transaction(async (client) => {
      await lockUser(client, row.id);
      const current = await user(row.id, client);
      if (
        current.role === "company_member" &&
        !(await hasActiveCompanyMembership(client, current.id))
      )
        throw invalid();
      const fresh = await challenges.get(req.body.token, "invite", client);
      await challenges.consume(fresh, client);
      await revoke(current.id, client);
      const {
        rows: [updated],
      } = await client.query(
        "UPDATE users SET password_hash=$1,status=$2,mfa_secret=NULL,mfa_step=-1 WHERE id=$3 RETURNING *",
        [hash, current.mfa_enabled ? "pending" : "active", current.id],
      );
      return current.mfa_enabled
        ? { enrollment: await enroll(updated, "enroll", client) }
        : { current: updated };
    });
    await audit(req, "activation", "success", row.id);
    res.json(outcome.enrollment ?? (await auth.issue(res, outcome.current)));
  });
  api.post("/auth/enroll", async (req, res) => {
    const challenge = await challenges.get(req.body?.challengeToken, "enroll");
    const target = await user(challenge.user_id);
    if (target.status !== "pending" || !target.mfa_enabled) throw invalid();
    await budget(req, "enrollment", challenge.user_id);
    const secret = mfa.open(challenge.payload, challenge.user_id),
      step = await mfa.step(secret, req.body?.code);
    if (step === null) {
      await challenges.fail(challenge);
      return failed(req, "enrollment", challenge.user_id, challenge.user_id);
    }
    let codes;
    const row = await db.transaction(async (client) => {
      await lockUser(client, challenge.user_id);
      const current = await user(challenge.user_id, client);
      if (
        current.role === "company_member" &&
        !(await hasActiveCompanyMembership(client, current.id))
      )
        throw invalid();
      const fresh = await challenges.get(
        req.body.challengeToken,
        "enroll",
        client,
      );
      await challenges.consume(fresh, client);
      await revoke(challenge.user_id, client);
      const {
        rows: [updated],
      } = await client.query(
        "UPDATE users SET mfa_secret=$1,mfa_step=$2,mfa_enabled=1,status='active' WHERE id=$3 RETURNING *",
        [mfa.seal(secret, challenge.user_id), step, challenge.user_id],
      );
      codes = await recovery(challenge.user_id, client);
      return updated;
    });
    await audit(req, "mfa.enrolled", "success", row.id);
    res.json({ ...(await auth.issue(res, row)), recoveryCodes: codes });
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
    const canonical = normalizeUsername(username);
    const subject = `${canonical}:${req.ip}`;
    await budget(req, "recovery-password", subject);
    const {
      rows: [row],
    } = await db.query("SELECT * FROM users WHERE lower(username)=$1", [
      canonical,
    ]);
    if (
      !(await verify(password, row?.password_hash)) ||
      !row ||
      row.status !== "active" ||
      !row.mfa_enabled ||
      !row.mfa_secret
    )
      return failed(req, "recovery-password", subject, row?.id);
    await budget(req, "recovery", row.id);
    const result = await db.transaction(async (client) => {
      // Serialize recovery per account so two distinct valid codes cannot both
      // begin an enrollment; the row lock also revalidates the version.
      const {
        rows: [locked],
      } = await client.query("SELECT * FROM users WHERE id=$1 FOR UPDATE", [
        row.id,
      ]);
      if (
        !locked ||
        locked.password_hash !== row.password_hash ||
        locked.auth_version !== row.auth_version ||
        locked.status !== "active"
      )
        throw invalid();
      const { rowCount } = await client.query(
        "DELETE FROM recovery_codes WHERE hash=$1 AND user_id=$2",
        [digest(code), row.id],
      );
      if (!rowCount) return null;
      await revoke(row.id, client);
      const {
        rows: [pending],
      } = await client.query(
        "UPDATE users SET status='pending',mfa_secret=NULL,mfa_step=-1 WHERE id=$1 RETURNING *",
        [row.id],
      );
      await client.query("DELETE FROM recovery_codes WHERE user_id=$1", [
        row.id,
      ]);
      return { enrollment: await enroll(pending, "enroll", client) };
    });
    if (!result) return failed(req, "recovery", row.id, row.id);
    await audit(req, "recovery.started", "success", row.id);
    res.json(result.enrollment);
  });
  api.post("/auth/reset", async (req, res) => {
    const challenge = await challenges.get(req.body?.token, "reset");
    await budget(req, "reset", challenge.user_id);
    const row = await user(challenge.user_id);
    const data = validateUser({ ...row, password: req.body?.password });
    const hash = await hashPassword(data.password);
    await db.transaction(async (client) => {
      await lockUser(client, row.id);
      const fresh = await challenges.get(req.body.token, "reset", client);
      await challenges.consume(fresh, client);
      await revoke(row.id, client);
      await client.query("UPDATE users SET password_hash=$1 WHERE id=$2", [
        hash,
        row.id,
      ]);
    });
    await audit(req, "password.reset", "success", row.id);
    res.json({ ok: true });
  });
  api.post("/logout", auth.requireUser, async (req, res) => {
    await audit(req, "session.logout");
    await auth.logout(req, res);
    res.json({ ok: true });
  });
  api.post("/auth/reauth", auth.requireUser, async (req, res) => {
    const row = await user(req.user.id);
    const step = await identity(req, row, !!row.mfa_enabled);
    await db.transaction(async (client) => {
      await lockUser(client, row.id);
      await currentSession(req, row, client);
      if (row.mfa_enabled) {
        const { rowCount } = await client.query(
          "UPDATE users SET mfa_step=$1 WHERE id=$2 AND mfa_step<$1 AND auth_version=$3",
          [step, row.id, row.auth_version],
        );
        if (!rowCount) throw invalid();
      }
      await client.query("UPDATE sessions SET strong_at=$1 WHERE hash=$2", [
        Date.now(),
        req.session.hash,
      ]);
    });
    await audit(req, "reauth");
    res.json({ ok: true });
  });
  api.post("/auth/mfa/enable", auth.requireUser, async (req, res) => {
    const row = await user(req.user.id);
    if (row.mfa_enabled) throw badRequest("MFA já está ativado.");
    await identity(req, row);
    const result = await db.transaction(async (client) => {
      await lockUser(client, row.id);
      await currentSession(req, row, client);
      await client.query(
        "DELETE FROM auth_challenges WHERE user_id=$1 AND purpose='mfa-enable'",
        [row.id],
      );
      return enroll(row, "mfa-enable", client);
    });
    await audit(req, "mfa.enable.started", "success", row.id);
    res.json(result);
  });
  api.post("/auth/mfa/cancel", auth.requireUser, async (req, res) => {
    await db.query(
      "DELETE FROM auth_challenges WHERE user_id=$1 AND purpose='mfa-enable'",
      [req.user.id],
    );
    res.json({ ok: true });
  });
  api.post("/auth/mfa/confirm", auth.requireUser, async (req, res) => {
    const challenge = await challenges.get(
        req.body?.challengeToken,
        "mfa-enable",
      ),
      row = await user(req.user.id);
    if (challenge.user_id !== row.id || row.mfa_enabled) throw invalid();
    await budget(req, "enrollment", row.id);
    const secret = mfa.open(challenge.payload, row.id),
      step = await mfa.step(secret, req.body?.code);
    if (step === null) {
      await challenges.fail(challenge);
      return failed(req, "enrollment", row.id, row.id);
    }
    let codes;
    const current = await db.transaction(async (client) => {
      await lockUser(client, row.id);
      await currentSession(req, row, client);
      const {
        rows: [locked],
      } = await client.query("SELECT * FROM users WHERE id=$1", [row.id]);
      if (locked.mfa_enabled) throw invalid();
      const fresh = await challenges.get(
        req.body.challengeToken,
        "mfa-enable",
        client,
      );
      await challenges.consume(fresh, client);
      await revoke(row.id, client);
      const {
        rows: [updated],
      } = await client.query(
        "UPDATE users SET mfa_enabled=1,mfa_secret=$1,mfa_step=$2 WHERE id=$3 RETURNING *",
        [mfa.seal(secret, row.id), step, row.id],
      );
      codes = await recovery(row.id, client);
      return updated;
    });
    await audit(req, "mfa.enabled", "success", row.id);
    res.json({ ...(await auth.issue(res, current)), recoveryCodes: codes });
  });
  api.post("/auth/mfa/disable", auth.requireUser, async (req, res) => {
    const row = await user(req.user.id);
    if (!row.mfa_enabled) throw badRequest("MFA já está desativado.");
    const step = await identity(req, row, true);
    await db.transaction(async (client) => {
      await lockUser(client, row.id);
      const current = await currentSession(req, row, client);
      if (step <= current.mfa_step) throw invalid();
      await revoke(row.id, client);
      await client.query(
        "UPDATE users SET mfa_enabled=0,mfa_secret=NULL,mfa_step=-1 WHERE id=$1",
        [row.id],
      );
      await client.query("DELETE FROM recovery_codes WHERE user_id=$1", [
        row.id,
      ]);
    });
    await audit(req, "mfa.disabled", "success", row.id);
    await auth.logout(req, res);
    res.json({ ok: true });
  });
  api.post("/auth/activity", auth.requireUser, async (req, res) => {
    await limits.check("activity", req.user.id, 60);
    await limits.hit("activity", req.user.id);
    await db.query("UPDATE sessions SET activity_at=$1 WHERE hash=$2", [
      Date.now(),
      req.session.hash,
    ]);
    res.json({ ok: true });
  });
  api.post(
    "/auth/logout-all",
    auth.requireUser,
    auth.requireStrong,
    async (req, res) => {
      await revoke(req.user.id);
      await audit(req, "session.revoke-all");
      res.json({ ok: true });
    },
  );
  api.get("/auth/sessions", auth.requireAdmin, async (_req, res) =>
    res.json({
      items: (
        await db.query(
          "SELECT user_id,created_at,activity_at,expires_at FROM sessions",
        )
      ).rows.map((row) => ({
        user_id: row.user_id,
        created_at: Number(row.created_at),
        activity_at: Number(row.activity_at),
        expires_at: Number(row.expires_at),
      })),
    }),
  );
  api.post(
    "/auth/recovery-codes",
    auth.requireUser,
    auth.requireStrong,
    async (req, res) => {
      if (!(await user(req.user.id)).mfa_enabled)
        throw badRequest("Ative MFA para gerar códigos de recuperação.");
      const codes = await db.transaction((client) =>
        recovery(req.user.id, client),
      );
      await audit(req, "recovery.regenerated");
      res.json({ recoveryCodes: codes });
    },
  );
  api.post(
    "/auth/change-password",
    auth.requireUser,
    auth.requireStrong,
    async (req, res) => {
      const row = await user(req.user.id);
      const data = validateUser({ ...row, password: req.body?.password }),
        hash = await hashPassword(data.password);
      await db.transaction(async (client) => {
        await lockUser(client, row.id);
        const current = await user(row.id, client);
        const { rowCount } = await client.query(
          "SELECT 1 FROM sessions WHERE hash=$1 AND auth_version=$2",
          [req.session.hash, row.auth_version],
        );
        if (
          current.auth_version !== row.auth_version ||
          !rowCount
        )
          throw invalid();
        await revoke(row.id, client);
        await client.query("UPDATE users SET password_hash=$1 WHERE id=$2", [
          hash,
          row.id,
        ]);
      });
      await audit(req, "password.changed");
      res.json({ ok: true });
    },
  );
  api.post(
    "/auth/change-mfa",
    auth.requireUser,
    auth.requireStrong,
    async (req, res) => {
      if (!(await user(req.user.id)).mfa_enabled)
        throw badRequest("MFA não está ativado.");
      const result = await db.transaction(async (client) => {
        const {
          rows: [locked],
        } = await lockUser(client, req.user.id);
        if (!locked) throw invalid();
        // Revalidate the account and requesting session against the row just
        // locked: a concurrent disable or revocation that committed while this
        // request waited must not be overwritten, and no challenge may escape.
        const current = await currentSession(req, locked, client);
        if (!current.mfa_enabled || !current.mfa_secret)
          throw badRequest("MFA não está ativado.");
        await revoke(current.id, client);
        const {
          rows: [pending],
        } = await client.query(
          "UPDATE users SET status='pending',mfa_secret=NULL,mfa_step=-1 WHERE id=$1 RETURNING *",
          [current.id],
        );
        return enroll(pending, "enroll", client);
      });
      await audit(req, "mfa.change");
      await auth.logout(req, res);
      res.json(result);
    },
  );
  api.get("/security-audit", auth.requireAdmin, async (_req, res) =>
    res.json({
      items: (
        await db.query(
          "SELECT * FROM security_audit ORDER BY id DESC LIMIT 100",
        )
      ).rows.map((row) => ({ ...row, at: Number(row.at) })),
    }),
  );
  const guard = [auth.requireAdmin, auth.requireStrong];
  // Caller holds lockAdminMutations. The count runs inside the same transaction:
  // two concurrent demotions of distinct administrators cannot each observe two
  // active admins.
  const lastAdmin = async (client, current, nextRole, nextStatus) => {
    if (
      current.role === "admin" &&
      current.status === "active" &&
      (nextRole !== "admin" || nextStatus !== "active")
    ) {
      const {
        rows: [{ n }],
      } = await client.query(
        "SELECT COUNT(*)::int n FROM users WHERE role='admin' AND status='active'",
      );
      if (n <= 1)
        throw new HttpError(409, "Mantenha pelo menos um administrador ativo.");
    }
  };
  api.get("/users", auth.requireAdmin, async (_req, res) =>
    res.json({
      items: (
        await db.query(
          "SELECT id,name,username,role,status,created_at AS \"createdAt\" FROM users ORDER BY id",
        )
      ).rows,
    }),
  );
  api.post("/users", ...guard, async (req, res) => {
    const data = validateUser(req.body, { passwordRequired: false });
    if (data.password)
      throw badRequest("Use convite, sem senha definida pelo administrador.");
    const scope = parseCompanyInviteScope({ ...req.body, role: data.role });
    const result = await db.transaction(async (client) => {
      if (scope) {
        const {
          rows: [company],
        } = await client.query(
          "SELECT id, active FROM companies WHERE id=$1 FOR SHARE",
          [scope.companyId],
        );
        if (!company) throw new HttpError(404, "Empresa não encontrada.");
        if (!company.active)
          throw badRequest("Selecione uma empresa ativa.");
      }
      const {
        rows: [row],
      } = await client.query(
        "INSERT INTO users(name,username,password_hash,role,created_at) VALUES($1,$2,$3,$4,$5) RETURNING *",
        [data.name, data.username, "pending", data.role, new Date().toISOString()],
      );
      if (scope) {
        await client.query(
          "INSERT INTO company_memberships(company_id,user_id,role) VALUES($1,$2,$3)",
          [scope.companyId, row.id, scope.companyRole],
        );
      }
      const inviteToken = await challenges.issue(
        row,
        "invite",
        null,
        30 * 60000,
        client,
      );
      await audit(req, "account.created", "success", row.id, client);
      return { row, token: inviteToken };
    });
    await limits.hit("token:invite", result.row.id);
    res
      .status(201)
      .json({ user: publicUser(result.row), token: result.token });
  });
  api.post("/users/:id/invite", ...guard, async (req, res) => {
    const id = userId(req.params.id);
    await limits.check("token:invite", id, 10);
    await limits.hit("token:invite", id);
    const inviteToken = await db.transaction(async (client) => {
      const {
        rows: [row],
      } = await lockUser(client, id);
      if (!row) throw invalid();
      if (row.status !== "pending") throw badRequest("Conta já ativada.");
      if (
        row.role === "company_member" &&
        !(await hasActiveCompanyMembership(client, row.id))
      )
        throw new HttpError(409, "Conta sem vínculo com empresa ativa.");
      await client.query(
        "DELETE FROM auth_challenges WHERE user_id=$1 AND purpose='invite'",
        [row.id],
      );
      const tokenValue = await challenges.issue(
        row,
        "invite",
        null,
        30 * 60000,
        client,
      );
      await audit(req, "invite.issued", "success", row.id, client);
      return tokenValue;
    });
    res.json({ token: inviteToken });
  });
  api.post("/users/:id/reset", ...guard, async (req, res) => {
    const row = await user(userId(req.params.id));
    const token = await issueToken(row, "reset");
    await audit(req, "reset.issued", "success", row.id);
    res.json({ token });
  });
  api.post("/users/:id/revoke", ...guard, async (req, res) => {
    const row = await user(userId(req.params.id));
    await revoke(row.id);
    await audit(req, "session.revoked", "success", row.id);
    res.json({ ok: true });
  });
  api.patch("/users/:id", ...guard, async (req, res) => {
    if (
      Object.hasOwn(req.body ?? {}, "mfaEnabled") ||
      Object.hasOwn(req.body ?? {}, "mfa_enabled")
    )
      throw badRequest("Use os controles de MFA da própria conta.");
    const data = validateUser(req.body, { passwordRequired: false });
    if (data.password) throw badRequest("Use o fluxo de reset de senha.");
    const row = await db.transaction(async (client) => {
      await lockAdminMutations(client);
      const {
        rows: [current],
      } = await client.query("SELECT * FROM users WHERE id=$1 FOR UPDATE", [
        userId(req.params.id),
      ]);
      if (!current) throw invalid();
      const status = req.body.status ?? current.status;
      if (
        !["pending", "active", "disabled"].includes(status) ||
        (status === "active" &&
          (current.status === "pending" ||
            (current.mfa_enabled && !current.mfa_secret)))
      )
        throw badRequest("Estado inválido.");
      await lastAdmin(client, current, data.role, status);
      if (current.role === "company_member" && data.role !== "company_member") {
        await client.query("DELETE FROM company_memberships WHERE user_id=$1", [
          current.id,
        ]);
      }
      await client.query(
        "UPDATE users SET name=$1,username=$2,role=$3,status=$4 WHERE id=$5",
        [data.name, data.username, data.role, status, current.id],
      );
      if (current.role !== data.role || current.status !== status)
        await revoke(current.id, client);
      return user(current.id, client);
    });
    await audit(req, "account.changed", "success", row.id);
    res.json({ user: publicUser(row) });
  });
  api.delete("/users/:id", ...guard, async (req, res) => {
    await db.transaction(async (client) => {
      await lockAdminMutations(client);
      const {
        rows: [row],
      } = await client.query("SELECT * FROM users WHERE id=$1 FOR UPDATE", [
        userId(req.params.id),
      ]);
      if (!row) throw invalid();
      if (row.id === req.user.id)
        throw new HttpError(409, "Não é permitido excluir a própria conta.");
      await lastAdmin(client, row, "deleted", "disabled");
      await client.query("DELETE FROM users WHERE id=$1", [row.id]);
      await audit(req, "account.deleted", "success", row.id, client);
    });
    res.json({ ok: true });
  });
  return { audit };
}
