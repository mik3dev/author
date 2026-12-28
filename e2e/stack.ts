import { type ChildProcess, execFile, execFileSync } from 'node:child_process';
import { once } from 'node:events';
import { writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { test as base } from '@playwright/test';

export const AUTHOR = 'http://localhost:3000';
export const DEMO = 'http://localhost:3001';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
// A project of its own: a developer's data lives in the default one, `author`. And only the file
// that everybody has, without a developer's compose.override.yaml. The second file gives its images
// names of their own: the run does not replace those of that stack.
const COMPOSE = ['compose', '-p', 'author-e2e', '-f', 'compose.yaml', '-f', 'e2e/compose.yaml'];

const running = new Set<ChildProcess>();

/** The output of `docker compose ...`. When it fails, the error says what Docker said. */
export async function compose(...args: string[]): Promise<string> {
  const options = { cwd: ROOT, maxBuffer: 64 * 1024 * 1024 };
  const run = promisify(execFile)('docker', [...COMPOSE, ...args], options);
  running.add(run.child);
  try {
    return (await run).stdout;
  } finally {
    running.delete(run.child);
  }
}

/**
 * Builds and downloads every image, so that no test spends its time limit on it. Shows the
 * progress: the first time takes minutes.
 */
export function prepareImages(): void {
  const options = { cwd: ROOT, stdio: 'inherit' } as const;
  execFileSync('docker', [...COMPOSE, 'build'], options);
  // `build` leaves out the image that has nothing to build.
  execFileSync('docker', [...COMPOSE, 'pull', '--policy', 'missing', 'postgres'], options);
}

async function readSetupCode(): Promise<string> {
  const code = /Setup code: ([\w-]{43})/.exec(await compose('logs', 'author'))?.[1];
  if (code === undefined) throw new Error('author printed no setup code');
  return code;
}

/** `setupCode` starts a new, empty stack for the test, and is the code that its log shows. */
export const test = base.extend<{ compose: typeof compose; setupCode: string }>({
  // Playwright does not wait for a fixture or a test that passes its time limit or is interrupted,
  // and an `up` that lived on could create the stack after the last `down -v`. This fixture ends
  // after them, and stops what they left running.
  // eslint-disable-next-line no-empty-pattern -- Playwright reads here which fixtures it needs
  compose: async ({}, use, testInfo) => {
    await use(compose);
    for (const child of running) {
      child.kill();
      await once(child, 'close'); // not `exit`: Compose is a child of `docker`, with the same output
    }
    if (testInfo.status !== testInfo.expectedStatus) {
      await writeFile(testInfo.outputPath('compose.log'), await compose('logs', '--no-color'));
    }
  },
  setupCode: [
    async ({ compose }, use) => {
      await compose('down', '-v'); // of the test before, or of a run that was killed
      await compose('up', '--wait');
      await use(await readSetupCode());
    },
    { timeout: 120_000 },
  ],
});
