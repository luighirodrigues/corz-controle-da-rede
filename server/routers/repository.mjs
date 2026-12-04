function normalizeArray(value) {
  if (Array.isArray(value)) return [...value];
  if (typeof value === "string") {
    try {
      const parsed = JSON.parse(value);
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  }
  return [];
}

function formatTimestamp(value) {
  if (value == null) return null;
  if (value instanceof Date) return value.toISOString();
  if (typeof value === "number") return new Date(value).toISOString();
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? null : parsed.toISOString();
}

export function normalizeRouterRow(row) {
  if (!row) return null;
  return {
    id: Number(row.id ?? row.routerId),
    companyId: Number(row.company_id ?? row.companyId),
    name: row.name,
    brand: row.brand,
    model: row.model,
    managementHost: row.management_host ?? row.managementHost,
    managementPort: Number(row.management_port ?? row.managementPort),
    transport: row.transport,
    username: row.username,
    firmware: row.firmware ?? null,
    active: Boolean(row.active),
    configVersion: Number(row.config_version ?? row.configVersion ?? 1),
    hasCredential: Boolean(row.has_credential ?? row.hasCredential),
    sshHostFingerprint: row.ssh_host_fingerprint ?? row.sshHostFingerprint ?? null,
    httpsTrustProfile: row.https_trust_profile ?? row.httpsTrustProfile ?? null,
    lanNetworks: normalizeArray(row.lan_networks ?? row.lanNetworks),
    wanTargets: normalizeArray(row.wan_targets ?? row.wanTargets),
    connectionStatus: row.connection_status ?? row.connectionStatus ?? "untested",
    connectionTestedAt: formatTimestamp(row.connection_tested_at ?? row.connectionTestedAt),
    connectionTestedVersion:
      (row.connection_tested_version ?? row.connectionTestedVersion) == null
        ? null
        : Number(row.connection_tested_version ?? row.connectionTestedVersion),
    availableActions: normalizeArray(row.available_actions ?? row.availableActions),
  };
}

export function toRouterDto(row, availableActions) {
  const r = normalizeRouterRow(row);
  if (!r) return null;
  return {
    id: r.id,
    companyId: r.companyId,
    name: r.name,
    brand: r.brand,
    model: r.model,
    managementHost: r.managementHost,
    managementPort: r.managementPort,
    transport: r.transport,
    username: r.username,
    firmware: r.firmware,
    active: r.active,
    configVersion: r.configVersion,
    hasCredential: r.hasCredential,
    lanNetworks: r.lanNetworks,
    wanTargets: r.wanTargets,
    connectionStatus: r.connectionStatus,
    connectionTestedAt: r.connectionTestedAt,
    connectionTestedVersion: r.connectionTestedVersion,
    availableActions: Array.isArray(availableActions) ? availableActions : r.availableActions,
  };
}

const ROUTER_SELECT_COLUMNS = `
  r.id, r.company_id, r.name, r.brand, r.model, r.management_host, r.management_port,
  r.transport, r.username, r.firmware, r.active, r.config_version,
  r.ssh_host_fingerprint, r.https_trust_profile,
  r.lan_networks, r.wan_targets, r.connection_status,
  r.connection_tested_at, r.connection_tested_version, r.available_actions,
  (rc.router_id IS NOT NULL) AS has_credential
`;

export function createRouterRepository() {
  return {
    async listByCompany(exec, companyId) {
      const { rows } = await exec.query(
        `SELECT ${ROUTER_SELECT_COLUMNS}
         FROM routers r
         LEFT JOIN router_credentials rc ON rc.router_id = r.id
         WHERE r.company_id = $1
         ORDER BY r.id`,
        [companyId],
      );
      return rows;
    },

    async findById(exec, { companyId, routerId, forUpdate = false }) {
      if (forUpdate) {
        // Lock the router row alone first (FOR UPDATE cannot pair with LEFT JOIN).
        const {
          rows: [locked],
        } = await exec.query(
          `SELECT * FROM routers WHERE id = $1 AND company_id = $2 FOR UPDATE`,
          [routerId, companyId],
        );
        if (!locked) return null;
        const {
          rows: [cred],
        } = await exec.query(
          `SELECT 1 FROM router_credentials WHERE router_id = $1`,
          [routerId],
        );
        return { ...locked, has_credential: Boolean(cred) };
      }
      const {
        rows: [row],
      } = await exec.query(
        `SELECT ${ROUTER_SELECT_COLUMNS}
         FROM routers r
         LEFT JOIN router_credentials rc ON rc.router_id = r.id
         WHERE r.id = $1 AND r.company_id = $2`,
        [routerId, companyId],
      );
      return row ?? null;
    },

    async lockTargetKeys(tx, targetKeys) {
      const uniqueSorted = [...new Set(targetKeys.filter(Boolean))].sort();
      for (const key of uniqueSorted) {
        await tx.query("SELECT pg_advisory_xact_lock(hashtext($1))", [
          `corz:router-target:${key}`,
        ]);
      }
    },

    async findActiveTargetConflicts(tx, { companyId, managementHost, excludeRouterId = null }) {
      const { rows } = await tx.query(
        `SELECT r.id, r.company_id, c.active AS company_active
         FROM routers r
         JOIN companies c ON c.id = r.company_id
         WHERE r.active IS TRUE
           AND r.management_host = $1
           AND r.company_id <> $2
           AND ($3::integer IS NULL OR r.id <> $3::integer)`,
        [managementHost, companyId, excludeRouterId],
      );
      return rows;
    },

    async insertRouter(tx, data) {
      const {
        rows: [row],
      } = await tx.query(
        `INSERT INTO routers (
           company_id, name, brand, model, management_host, management_port,
           transport, username, firmware, active, config_version,
           ssh_host_fingerprint, https_trust_profile,
           lan_networks, wan_targets, connection_status,
           connection_tested_at, connection_tested_version, available_actions
         )
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NULL,$9,1,$10,$11,$12::jsonb,$13::jsonb,'untested',NULL,NULL,'[]'::jsonb)
         RETURNING *`,
        [
          data.companyId,
          data.name,
          data.brand,
          data.model,
          data.managementHost,
          data.managementPort,
          data.transport,
          data.username,
          data.active,
          data.sshHostFingerprint,
          data.httpsTrustProfile,
          JSON.stringify(data.lanNetworks),
          JSON.stringify(data.wanTargets),
        ],
      );
      return row;
    },

    async upsertCredential(tx, routerId, ciphertext, keyVersion = 1) {
      await tx.query(
        `INSERT INTO router_credentials (router_id, ciphertext, secret_ref, key_version, updated_at)
         VALUES ($1, $2, NULL, $3, now())
         ON CONFLICT (router_id)
         DO UPDATE SET ciphertext = excluded.ciphertext,
                       secret_ref = NULL,
                       key_version = excluded.key_version,
                       updated_at = now()`,
        [routerId, ciphertext, keyVersion],
      );
    },

    async getEncryptedSecret(exec, routerId) {
      const {
        rows: [row],
      } = await exec.query(
        `SELECT ciphertext FROM router_credentials WHERE router_id = $1`,
        [routerId],
      );
      return row?.ciphertext ?? null;
    },

    async updateRouter(tx, { companyId, routerId, fields }) {
      const {
        rows: [row],
      } = await tx.query(
        `UPDATE routers
         SET name = $1,
             brand = $2,
             model = $3,
             management_host = $4,
             management_port = $5,
             transport = $6,
             username = $7,
             firmware = $8,
             active = $9,
             config_version = $10,
             ssh_host_fingerprint = $11,
             https_trust_profile = $12,
             lan_networks = $13::jsonb,
             wan_targets = $14::jsonb,
             connection_status = $15,
             connection_tested_at = $16,
             connection_tested_version = $17,
             available_actions = $18::jsonb,
             updated_at = now()
         WHERE id = $19 AND company_id = $20
         RETURNING *`,
        [
          fields.name,
          fields.brand,
          fields.model,
          fields.managementHost,
          fields.managementPort,
          fields.transport,
          fields.username,
          fields.firmware,
          fields.active,
          fields.configVersion,
          fields.sshHostFingerprint,
          fields.httpsTrustProfile,
          JSON.stringify(fields.lanNetworks),
          JSON.stringify(fields.wanTargets),
          fields.connectionStatus,
          fields.connectionTestedAt,
          fields.connectionTestedVersion,
          JSON.stringify(fields.availableActions),
          routerId,
          companyId,
        ],
      );
      return row ?? null;
    },

    async saveConnectionTest(
      tx,
      { companyId, routerId, expectedConfigVersion, status, firmware, testedAt, availableActions },
    ) {
      const {
        rows: [row],
      } = await tx.query(
        `UPDATE routers
         SET connection_status = $1,
             firmware = $2,
             connection_tested_at = $3,
             connection_tested_version = $4,
             available_actions = $5::jsonb,
             updated_at = now()
         WHERE id = $6 AND company_id = $7 AND config_version = $8 AND active IS TRUE
         RETURNING *`,
        [
          status,
          firmware,
          testedAt,
          expectedConfigVersion,
          JSON.stringify(availableActions),
          routerId,
          companyId,
          expectedConfigVersion,
        ],
      );
      return row ?? null;
    },
  };
}
