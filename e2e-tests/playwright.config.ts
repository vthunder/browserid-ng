import { defineConfig, devices } from '@playwright/test';

export default defineConfig({
  testDir: './tests',
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  // E2E_RETRIES=0 in the release-candidate job: a flake is a failure there.
  retries: process.env.E2E_RETRIES !== undefined ? Number(process.env.E2E_RETRIES) : process.env.CI ? 2 : 0,
  workers: process.env.CI ? 1 : undefined,
  reporter: 'html',

  use: {
    // Base URL for the broker
    baseURL: process.env.BROKER_URL || 'http://localhost:3000',
    trace: 'on-first-retry',
  },

  projects: [
    {
      name: 'chromium',
      use: { ...devices['Desktop Chrome'] },
    },
  ],

  // Run broker before tests
  webServer: {
    // DISABLE_SMTP=1 prevents .env from enabling SMTP (checked before .env loads).
    // BROWSERID_INSECURE_RELAXED_RATE_LIMITS_FOR_TESTS=1: the whole suite runs
    // from one source IP against one broker, so the per-IP / per-origin caps
    // are raised 100x (test-only; the broker refuses it off loopback).
    // ATPROTO_BRIDGE_URL= (empty) turns off the Bluesky-handle lookup: left
    // on, the broker asks the production bridge about every test domain,
    // and a slow or failed answer (up to 10 s, retried every 30 s) stalls
    // whichever tests are waiting on that domain. Tests of the Bluesky lane
    // stub discovery themselves.
    // BROWSERID_INSECURE_OFFLINE_DNS_FOR_TESTS=1, as the rc job sets: without
    // it every address lookup and every cert check asks real DNS about
    // example.com (about 0.7 s each, several per sign-in), which made steps
    // slow and now and then too slow.
    command: 'BROWSERID_INSECURE_OFFLINE_DNS_FOR_TESTS=1 ATPROTO_BRIDGE_URL= DISABLE_SMTP=1 AGENT_PROVISIONING=1 BROWSERID_INSECURE_RELAXED_RATE_LIMITS_FOR_TESTS=1 cargo run -p browserid-broker',
    url: 'http://localhost:3000/.well-known/browserid',
    cwd: '..',
    // E2E_EXTERNAL_BROKER=1: a broker (the release-candidate job's image) is
    // already serving :3000; never start a second one.
    reuseExistingServer: !process.env.CI || !!process.env.E2E_EXTERNAL_BROKER,
    timeout: 120000,
  },
});
