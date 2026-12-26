import { randomBytes } from 'node:crypto';
import { chown, link, open, unlink } from 'node:fs/promises';
import { join } from 'node:path';
import { Logger } from '@nestjs/common';
import { generateKek } from '@mik3dev/auth-envelope';

// The `node` user of the official image, which the server runs as.
const SERVER_UID = 1000;
const SERVER_GID = 1000;

export type SecretDirs = { db: string; server: string };

async function syncDir(dir: string): Promise<void> {
  const handle = await open(dir, 'r');
  try {
    await handle.sync();
  } finally {
    await handle.close();
  }
}

/**
 * Creates `dir/name` unless it exists. The content goes to a temporary file that is synced and then
 * hard-linked into place: a crash never leaves a partial file, and `link` never overwrites.
 */
async function createFile(
  dir: string,
  name: string,
  content: string,
  mode: number,
): Promise<boolean> {
  const temporary = join(dir, `.${name}.${randomBytes(6).toString('hex')}.tmp`);
  const handle = await open(temporary, 'wx', mode);
  try {
    try {
      await handle.writeFile(content);
      await handle.chmod(mode); // whatever the umask removed
      await handle.sync();
    } finally {
      await handle.close();
    }
    await link(temporary, join(dir, name));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'EEXIST') return false;
    throw error;
  } finally {
    await unlink(temporary);
  }
  await syncDir(dir);
  return true;
}

/** The database password and the KEK, each created only if missing. Returns the names created. */
export async function writeMissingSecrets({ db, server }: SecretDirs): Promise<string[]> {
  const secrets = [
    // Postgres reads it under its own uid.
    { dir: db, name: 'db-password', content: randomBytes(32).toString('base64url'), mode: 0o444 },
    { dir: server, name: 'kek', content: generateKek('aes-kw').key, mode: 0o400 },
  ];
  const created: string[] = [];
  for (const { dir, name, content, mode } of secrets) {
    if (await createFile(dir, name, content, mode)) created.push(name);
  }
  return created;
}

async function main([db, server]: string[]): Promise<void> {
  if (!db || !server) throw new Error('usage: generate-secrets <db-dir> <server-dir>');
  const created = await writeMissingSecrets({ db, server });
  // On every run, not only after creating it: a crash in between must not leave it unreadable.
  await chown(join(server, 'kek'), SERVER_UID, SERVER_GID);
  new Logger('Secrets').log(created.length ? `created ${created.join(', ')}` : 'nothing to create');
}

if (import.meta.main) await main(process.argv.slice(2));
