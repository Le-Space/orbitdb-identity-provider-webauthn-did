/**
 * The `./vault` entry stays light: an application that keeps its data outside
 * OrbitDB imports the vault without OrbitDB, ucanto, libp2p or anything else.
 *
 * Walks the entry's import graph from the source, file by file, and fails on
 * the first import of a package — whatever a bundler would make of it.
 */
import { test, expect } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const pkg = JSON.parse(readFileSync(resolve(root, 'package.json'), 'utf8'));

/** Every module specifier in a source file: static imports and re-exports. */
function specifiers(source) {
  const found = [];
  const pattern =
    /(?:^|[\s;])(?:import|export)\s[^'"`]*?\sfrom\s*['"]([^'"]+)['"]|(?:^|[\s;])import\s*['"]([^'"]+)['"]|import\(\s*['"]([^'"]+)['"]\s*\)/g;
  for (const match of source.matchAll(pattern)) {
    found.push(match[1] ?? match[2] ?? match[3]);
  }
  return found;
}

/** The files the entry loads, and every package any of them imports. */
function importGraph(entry) {
  const files = new Set();
  const packages = new Set();
  const visit = (file) => {
    if (files.has(file)) return;
    files.add(file);
    for (const specifier of specifiers(readFileSync(file, 'utf8'))) {
      if (specifier.startsWith('.')) visit(resolve(dirname(file), specifier));
      else packages.add(specifier);
    }
  };
  visit(resolve(root, entry));
  return {
    files: [...files].map((f) => f.slice(root.length)),
    packages: [...packages],
  };
}

test('the ./vault entry imports no package at all', () => {
  const entry = pkg.exports['./vault'];
  expect(entry).toEqual({
    types: './types/vault.d.ts',
    import: './src/vault/index.js',
  });

  const { files, packages } = importGraph(entry.import);
  expect(packages).toEqual([]);
  // The keeper, the vault and the PRF keys, and nothing of the provider itself.
  expect(files).toContain('src/keystore/vault-keeper.js');
  expect(files).toContain('src/keystore/vault.js');
  expect(files).toContain('src/keystore/prf-keys.js');
  expect(files.some((f) => /provider|identity|keystore\/index/.test(f))).toBe(
    false
  );
});

test('only the files that act on import are marked as having side effects', () => {
  // A bundler may drop an imported module nobody uses unless it is listed.
  // The elements entry registers <passkey-step-dialog>, the worker installs
  // its message handler; every other module only defines things.
  expect(pkg.sideEffects).toEqual([
    './src/elements/index.js',
    './src/standalone/worker/ed25519-keystore.worker.js',
  ]);
  const { files } = importGraph(pkg.exports['./vault'].import);
  for (const marked of pkg.sideEffects) {
    expect(files).not.toContain(marked.slice(2));
  }
});

test('the ./vault/handover entry imports the two hpke-js packages and no other', () => {
  // The one place the vault needs packages (#113): HPKE and X-Wing, pinned
  // exactly. Everything else it loads is the vault's own.
  const entry = pkg.exports['./vault/handover'];
  expect(entry).toEqual({
    types: './types/vault-handover.d.ts',
    import: './src/vault/handover.js',
  });
  const { files, packages } = importGraph(entry.import);
  expect(packages.sort()).toEqual(['@hpke/core', '@hpke/hybridkem-x-wing']);
  for (const name of packages) {
    expect(pkg.dependencies[name]).toMatch(/^\d+\.\d+\.\d+$/);
  }
  expect(files.some((f) => /provider|identity|keystore\/index/.test(f))).toBe(
    false
  );
  for (const marked of pkg.sideEffects) {
    expect(files).not.toContain(marked.slice(2));
  }
});

test('nothing else loads the hand-over: not ./vault, not the main entry', () => {
  for (const entry of [
    './src/vault/index.js',
    './src/index.js',
    './src/standalone/index.js',
  ]) {
    expect(importGraph(entry).files).not.toContain('src/keystore/handover.js');
  }
});

test('the walk sees a package import where there is one', () => {
  // The main entry imports OrbitDB's companions; the walk has to notice.
  expect(importGraph('src/index.js').packages.length).toBeGreaterThan(0);
});

test('the ./vault entry offers the vault, its keeper and the PRF keys', async () => {
  const vault = await import('../src/vault/index.js');
  expect(Object.keys(vault).sort()).toEqual(
    [
      'PrfUnavailableError',
      'VaultError',
      'addSlot',
      'createVault',
      'createVaultKeeper',
      'deriveAesKey',
      'deriveSubkey',
      'generationOf',
      'openVault',
      'readPrfOutput',
      'removeSlot',
      'replacePayload',
      'rootOf',
      'rootPayload',
      'slotIdFor',
    ].sort()
  );
  const main = await import('../src/index.js');
  const standalone = await import('../src/standalone/index.js');
  for (const name of ['createVaultKeeper', 'rootPayload', 'rootOf']) {
    expect(main[name]).toBe(vault[name]);
    expect(standalone[name]).toBe(vault[name]);
  }
});

test('the ./vault/handover entry offers sealing for one reader, and nothing more', async () => {
  const handover = await import('../src/vault/handover.js');
  expect(Object.keys(handover).sort()).toEqual(
    [
      'AGREEMENT_PUBLIC_KEY_BYTES',
      'HANDOVER_KEM',
      'HANDOVER_VERSION',
      'VaultError',
      'deriveAgreementKey',
      'openSealed',
      'sealFor',
    ].sort()
  );
  const vault = await import('../src/vault/index.js');
  expect(handover.VaultError).toBe(vault.VaultError);
});
