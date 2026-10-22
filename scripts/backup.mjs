import { DatabaseSync, backup } from 'node:sqlite';
import { existsSync } from 'node:fs';
import { mkdir } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

export async function createBackup(source, destination) {
  const input = resolve(source);
  const output = resolve(destination);
  if (input.toLowerCase() === output.toLowerCase()) throw new Error('O destino deve ser diferente do banco em uso.');
  if (!existsSync(input)) throw new Error('O banco de origem não existe.');
  if (existsSync(output)) throw new Error('O arquivo de destino já existe. Escolha outro nome.');
  await mkdir(dirname(output), { recursive: true });
  const database = new DatabaseSync(input, { readOnly: true });
  try { await backup(database, output); }
  finally { database.close(); }
  return output;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const timestamp = new Date().toISOString().replaceAll(':', '-').replaceAll('.', '-');
  try {
    const destination = await createBackup(process.env.DB_PATH || 'data/corz.sqlite', process.argv[2] || `data/backups/corz-${timestamp}.sqlite`);
    console.log(`Backup criado: ${destination}`);
  } catch (error) { console.error(error.message); process.exitCode = 1; }
}
