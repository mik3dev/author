// The files that pages load from a package: copied into public/ by the build, and before the tests.
import { copyFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

export default function copyAssets() {
  const htmx = createRequire(import.meta.url).resolve('htmx.org/dist/htmx.min.js');
  copyFileSync(htmx, fileURLToPath(new URL('public/htmx.min.js', import.meta.url)));
}

if (import.meta.main) copyAssets(); // run by the build; Vitest calls the export
