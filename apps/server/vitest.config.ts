import swc from 'unplugin-swc';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  // SWC (unlike esbuild) emits decorator metadata, which Nest DI relies on.
  plugins: [swc.vite({ module: { type: 'es6' } })],
  test: {
    environment: 'node',
    globalSetup: './copy-assets.mjs',
    include: ['src/**/*.spec.ts', 'test/**/*.spec.ts'],
    coverage: {
      provider: 'v8',
      include: ['src/**/*.ts'], // also the files no test imports
      thresholds: { lines: 80, functions: 80, statements: 80, branches: 80 },
    },
  },
});
