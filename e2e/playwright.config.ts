import { defineConfig, devices } from '@playwright/test';

const ci = Boolean(process.env.CI);

export default defineConfig({
  testDir: '.',
  globalSetup: './global-setup.ts',
  workers: 1, // there is one stack, on fixed ports
  forbidOnly: ci,
  retries: ci ? 1 : 0,
  reporter: ci ? [['list'], ['github']] : 'list',
  use: {
    screenshot: 'only-on-failure',
    trace: ci ? 'on-first-retry' : 'retain-on-failure',
  },
  // They treat `form-action` on the redirects after a form differently.
  projects: [
    { name: 'chromium', use: devices['Desktop Chrome'] },
    { name: 'firefox', use: devices['Desktop Firefox'] },
  ],
});
