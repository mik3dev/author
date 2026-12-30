import { chmod, mkdir, mkdtemp, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { writeMissingSecrets } from './generate-secrets.js';

describe('writeMissingSecrets', () => {
  let root: string;
  let dirs: { db: string; server: string };

  beforeEach(async () => {
    root = await mkdtemp(join(tmpdir(), 'author-secrets-'));
    dirs = { db: join(root, 'db'), server: join(root, 'server') };
    await mkdir(dirs.db);
    await mkdir(dirs.server);
  });

  afterEach(async () => {
    await chmod(dirs.server, 0o700);
    await rm(root, { recursive: true, force: true });
  });

  const contents = async ({ db, server }: typeof dirs) => ({
    password: await readFile(join(db, 'db-password'), 'utf8'),
    kek: await readFile(join(server, 'kek'), 'utf8'),
  });
  const mode = async (path: string) => (await stat(path)).mode & 0o777;

  it('creates both files once and never overwrites them', async () => {
    expect(await writeMissingSecrets(dirs)).toEqual(['db-password', 'kek']);
    const first = await contents(dirs);
    expect(await writeMissingSecrets(dirs)).toEqual([]);
    expect(await contents(dirs)).toEqual(first);
  });

  it('writes 32 random bytes in each, in the form the server reads', async () => {
    await writeMissingSecrets(dirs);
    const { password, kek } = await contents(dirs);
    expect(password).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(kek).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(password).not.toBe(kek);
  });

  it('lets any user read the database password and only the owner read the KEK', async () => {
    await writeMissingSecrets(dirs);
    expect(await mode(join(dirs.db, 'db-password'))).toBe(0o444);
    expect(await mode(join(dirs.server, 'kek'))).toBe(0o400);
  });

  it('keeps a file that is already there and creates only the other', async () => {
    await writeFile(join(dirs.server, 'kek'), 'provided by the operator');
    expect(await writeMissingSecrets(dirs)).toEqual(['db-password']);
    expect((await contents(dirs)).kek).toBe('provided by the operator');
  });

  it('leaves no temporary file behind', async () => {
    await writeMissingSecrets(dirs);
    await writeMissingSecrets(dirs);
    expect(await readdir(dirs.db)).toEqual(['db-password']);
    expect(await readdir(dirs.server)).toEqual(['kek']);
  });

  it('fails and leaves nothing when a directory cannot be written', async () => {
    await chmod(dirs.server, 0o500);
    await expect(writeMissingSecrets(dirs)).rejects.toThrow(/EACCES/);
    expect(await readdir(dirs.server)).toEqual([]);
  });
});
