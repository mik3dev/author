import { execFile, execFileSync } from 'node:child_process';
import { writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { test as base } from '@playwright/test';

export const AUTHOR = 'http://localhost:3000';
export const DEMO = 'http://localhost:3001';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
// A project of its own: a developer's data lives in the default one, `author`. And only the file
// that everybody has, without a developer's compose.override.yaml.
const COMPOSE = ['compose', '-p', 'author-e2e', '-f', 'compose.yaml'];

/** The output of `docker compose ...`. When it fails, the error says what Docker said. */
export async function compose(...args: string[]): Promise<string> {
  const options = { cwd: ROOT, maxBuffer: 64 * 1024 * 1024 };
  return (await promisify(execFile)('docker', [...COMPOSE, ...args], options)).stdout;
}

/** Shows its progress: the first time takes minutes. */
export function build(): void {
  execFileSync('docker', [...COMPOSE, 'build'], { cwd: ROOT, stdio: 'inherit' });
}

async function readSetupCode(): Promise<string> {
  const code = /Setup code: ([\w-]{43})/.exec(await compose('logs', 'author'))?.[1];
  if (code === undefined) throw new Error('author printed no setup code');
  return code;
}

/** `setupCode` starts a new, empty stack for the test, and is the code that its log shows. */
export const test = base.extend<{ setupCode: string }>({
  setupCode: [
    // eslint-disable-next-line no-empty-pattern -- Playwright reads here which fixtures it needs
    async ({}, use, testInfo) => {
      await compose('down', '-v'); // of the test before, or of a run that was killed
      let started = false;
      try {
        await compose('up', '--wait');
        const code = await readSetupCode();
        started = true;
        await use(code);
      } finally {
        if (!started || testInfo.status !== testInfo.expectedStatus) {
          await writeFile(testInfo.outputPath('compose.log'), await compose('logs', '--no-color'));
        }
      }
    },
    { timeout: 120_000 },
  ],
});
