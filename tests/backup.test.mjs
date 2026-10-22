import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';

test('backup preserves committed WAL records while the source stays open', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'corz-backup-'));
  const source = join(directory, 'source.sqlite');
  const destination = join(directory, 'backup.sqlite');
  const database = new DatabaseSync(source);
  try {
    database.exec("PRAGMA journal_mode=WAL; CREATE TABLE events(id INTEGER PRIMARY KEY, value TEXT); INSERT INTO events(value) VALUES('committed');");
    const { createBackup } = await import('../scripts/backup.mjs');
    await createBackup(source, destination);
    const restored = new DatabaseSync(destination, { readOnly: true });
    try { assert.equal(restored.prepare('SELECT value FROM events').get().value, 'committed'); }
    finally { restored.close(); }
    await assert.rejects(() => createBackup(source, destination), /existe/);
    await assert.rejects(() => createBackup(source, source), /diferente/);
  } finally {
    database.close();
    await rm(directory, { recursive: true, force: true });
  }
});
