import js from '@eslint/js';
import globals from 'globals';
import tseslint from 'typescript-eslint';
import { defineConfig } from 'eslint/config';

const OAUTH_ONLY = 'src/oauth/ imports only node:crypto and its own files.';

export default defineConfig([
  { ignores: ['**/dist/**', '**/coverage/**', '**/public/htmx.min.js', '.superpowers/**'] },
  {
    files: ['**/*.{js,mjs,cjs,ts,mts,cts}'],
    extends: [js.configs.recommended],
    languageOptions: { globals: globals.node },
  },
  tseslint.configs.recommended,
  // The scripts that the pages load.
  { files: ['apps/*/public/**/*.js'], languageOptions: { globals: globals.browser } },
  {
    // The protocol rules must stay movable into a library package (spec 8.1).
    files: ['apps/server/src/oauth/**'],
    ignores: ['**/*.spec.ts'],
    rules: {
      'no-restricted-imports': [
        'error',
        { patterns: [{ regex: '^(?!node:crypto$|\\./(?!.*\\.\\.))', message: OAUTH_ONLY }] },
      ],
      // no-restricted-imports does not see import().
      'no-restricted-syntax': ['error', { selector: 'ImportExpression', message: OAUTH_ONLY }],
    },
  },
]);
