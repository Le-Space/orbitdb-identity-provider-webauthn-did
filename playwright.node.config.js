import { defineConfig } from '@playwright/test';

delete process.env.NO_COLOR;

/**
 * Node-context test suites.
 *
 * These import the package directly and never open a page, so they need
 * neither a browser nor a demo server. The main playwright.config.js declares
 * a `webServer`, which makes every run there boot and build a demo — too slow
 * to sit in front of `npm version` / `npm publish`, and needless in CI, where
 * the "Run Node-context tests" step runs this config. Listing a file here is
 * what makes CI run it.
 *
 * Files listed here that do not exist yet are simply not matched, so this
 * config stays valid regardless of which branches have landed.
 */
export default defineConfig({
  testDir: './tests',
  testMatch: [
    'standalone-toolkit.test.js',
    'webauthn-debug-log.test.js',
    'webauthn-extension-support.test.js',
    'webauthn-varsig-challenge.test.js',
    'webauthn-attestation-parsing.test.js',
    'webauthn-user-handle.test.js',
    'webauthn-two-peer-replication.test.js',
    'identity-forgery.test.js',
    'identity-proof-context.test.js',
    'session-keystore.test.js',
    'worker-signer.test.js',
    'p256-signature-shapes.test.js',
    'webauthn-recovery.test.js',
    'p256-wallet-primitives.test.js',
    'passkey-wallet-session-key.test.js',
    'passkey-wallet-erc7739.test.js',
    'passkey-wallet-retry.test.js',
    'passkey-wallet-limits.test.js',
    'prf-keys.test.js',
    'vault.test.js',
    'vault-keeper.test.js',
    'vault-generation.test.js',
    'vault-entry.test.js',
    'vault-handover.test.js',
    'webauthn-authenticator-type.test.js',
    'secret-signer.test.js',
    'stale-identity-cache.test.js',
    'ipfs-identity-storage.test.js',
    'passkey-steps.test.js',
  ],
  fullyParallel: false,
  forbidOnly: !!process.env.CI,
  retries: 0,
  workers: 1,
  reporter: process.env.CI ? 'github' : 'line',
  projects: [{ name: 'node' }],
});
