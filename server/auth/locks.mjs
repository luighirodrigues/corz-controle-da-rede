// Transactional advisory locks scoped to the current schema. The bootstrap CLI
// and the development setup route share the same key so both cannot create a
// first administrator; admin mutations share one lock so concurrent demotions
// cannot remove the last active administrator.
export const INITIAL_ADMIN_LOCK = "corz:initial-admin";
export const ADMIN_MUTATION_LOCK = "corz:admin-mutations";

export async function lockTransient(client, scope) {
  await client.query(
    "SELECT pg_advisory_xact_lock(hashtext($1 || ':' || current_schema()))",
    [scope],
  );
}

export const lockInitialAdmin = (client) =>
  lockTransient(client, INITIAL_ADMIN_LOCK);
export const lockAdminMutations = (client) =>
  lockTransient(client, ADMIN_MUTATION_LOCK);
