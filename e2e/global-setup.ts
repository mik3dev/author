import { connect } from 'node:net';
import { compose, prepareImages } from './stack.js';

const answers = (host: string, port: number): Promise<boolean> =>
  new Promise(resolve => {
    const socket = connect({ host, port });
    socket.once('connect', () => {
      socket.destroy();
      resolve(true);
    });
    socket.once('error', () => resolve(false));
  });

/**
 * By connecting, on both addresses of `localhost`. Listening would not tell: macOS lets a second
 * program take 127.0.0.1 while the first one has every address.
 */
async function requireFree(port: number): Promise<void> {
  const taken = await Promise.all(['127.0.0.1', '::1'].map(host => answers(host, port)));
  if (!taken.includes(true)) return;
  throw new Error(
    [
      `Port ${port} is taken, and the end-to-end tests need it. Nothing was touched.`,
      'Stop what listens there and try again. If it is author itself:',
      '  docker compose down                     your own one; its data stays',
      '  docker compose -p author-e2e down -v    what is left of a test run that was killed',
    ].join('\n'),
  );
}

/** Before all tests. What it returns runs after them, also when they fail or are interrupted. */
export default async function globalSetup(): Promise<() => Promise<void>> {
  await requireFree(3000);
  await requireFree(3001);
  prepareImages();
  return async () => {
    await compose('down', '-v');
  };
}
