/**
 * OrbitDB's verified-identity cache refuses another session of the same
 * passkey (orbitdb/orbitdb#1258), and the provider's wrapper lets it through
 * — without letting through anything OrbitDB was right to refuse.
 *
 * Two sessions of one passkey: two `Identities` instances, two keystores,
 * the same mock credential. The PRF-derived signing key is the same in both,
 * so `publicKey` and `signatures.id` agree; the WebAuthn proof in
 * `signatures.publicKey` is a fresh assertion each time. A third instance
 * plays the peer that verifies them: the first session goes into its cache,
 * and up to @orbitdb/core 4.0.1 the second — same DID, valid proof — came back
 * `false` from OrbitDB. 4.0.2 keys that cache by the identity's hash, so both
 * verify there with or without the wrapper.
 */
import { createHash } from 'node:crypto';

import { test, expect } from '@playwright/test';
import {
  Identities,
  KeyStore,
  MemoryStorage,
  useIdentityProvider,
} from '@orbitdb/core';
import Identity from '@orbitdb/core/src/identities/identity.js';
import { recoverPublicKey } from 'viem';

import { OrbitDBWebAuthnIdentityProviderFunction } from '../src/keystore/provider.js';
import {
  withoutStaleIdentityCache,
  createIdentities,
} from '../src/keystore/stale-identity-cache.js';
import { WebAuthnDIDProvider } from '../src/webauthn/provider.js';
import { clearIdentityProofs } from '../src/webauthn/identity-proof-store.js';
import {
  createMockAuthenticator,
  installMockAuthenticator,
} from './helpers/mock-authenticator.js';
import { silenceWebAuthnDebugLogging } from './helpers/two-peer.js';

let restoreAuthenticator;
let restoreLogging;
test.beforeEach(async () => {
  restoreLogging = silenceWebAuthnDebugLogging();
  restoreAuthenticator = installMockAuthenticator(
    await createMockAuthenticator()
  );
  try {
    useIdentityProvider(OrbitDBWebAuthnIdentityProviderFunction);
  } catch {
    // registered by an earlier test
  }
});
test.afterEach(() => {
  restoreAuthenticator?.();
  restoreLogging?.();
});

async function orbitIdentities() {
  const keystore = await KeyStore({ storage: await MemoryStorage() });
  return Identities({ keystore, storage: await MemoryStorage() });
}

/**
 * One session of the passkey: its own keystore, the same credential, and no
 * proof remembered from before — the provider keeps the last proof in storage
 * so a browser does not ask the passkey twice, which is exactly what another
 * device does not have.
 */
async function session(credential) {
  clearIdentityProofs();
  const identities = await orbitIdentities();
  return identities.createIdentity({
    provider: OrbitDBWebAuthnIdentityProviderFunction({
      webauthnCredential: credential,
    }),
  });
}

test.describe('two sessions of one passkey', () => {
  test('both sessions verify, with OrbitDB alone and with the wrapper', async () => {
    const credential = await WebAuthnDIDProvider.createCredential({
      userId: 'alice',
      displayName: 'Alice',
    });
    const first = await session(credential);
    const second = await session(credential);

    // The shape of the problem: same DID, same signing key, same id
    // signature — a different proof.
    expect(second.id).toBe(first.id);
    expect(second.publicKey).toBe(first.publicKey);
    expect(second.signatures.id).toBe(first.signatures.id);
    expect(second.signatures.publicKey).not.toBe(first.signatures.publicKey);

    // A peer that met the first session first.
    const peer = await orbitIdentities();
    expect(await peer.verifyIdentity(first)).toBe(true);
    // Up to 4.0.1 a cache hit on signatures.id, and isEqual failed. 4.0.2
    // keys the cache by the identity's hash.
    expect(await peer.verifyIdentity(second)).toBe(true);

    // The same peer, wrapped: still both.
    withoutStaleIdentityCache(peer);
    expect(await peer.verifyIdentity(second)).toBe(true);
    expect(await peer.verifyIdentity(first)).toBe(true);

    // And a peer built with `createIdentities` never had the problem.
    const wrapped = await createIdentities({
      keystore: await KeyStore({ storage: await MemoryStorage() }),
      storage: await MemoryStorage(),
    });
    expect(await wrapped.verifyIdentity(first)).toBe(true);
    expect(await wrapped.verifyIdentity(second)).toBe(true);
  });

  test('a forged second session is still refused', async () => {
    const credential = await WebAuthnDIDProvider.createCredential({
      userId: 'alice',
      displayName: 'Alice',
    });
    const first = await session(credential);
    const peer = withoutStaleIdentityCache(await orbitIdentities());
    expect(await peer.verifyIdentity(first)).toBe(true);

    // Same id signature, but a proof that proves nothing: the provider says no.
    const forgedProof = {
      ...first,
      signatures: { ...first.signatures, publicKey: 'not-a-proof' },
    };
    expect(await peer.verifyIdentity(forgedProof)).toBe(false);
    // Another provider's identity with this shape: OrbitDB's no stands.
    expect(await peer.verifyIdentity({ ...first, type: 'publickey' })).toBe(
      false
    );
    // Not an identity at all.
    expect(await peer.verifyIdentity({ type: 'webauthn' })).toBe(false);
  });
});

test.describe('withoutStaleIdentityCache on a fake', () => {
  /** An identity's shape, made up; its proof proves nothing. */
  const identity = (over = {}) => ({
    id: 'did:key:zDnaeExampleOnlyNotARealKeyAAAAAAAAAAAAAAAAAAAAAAAA',
    hash: 'zdpuExampleIdentityHash',
    bytes: new Uint8Array([1]),
    publicKey: '02' + 'ab'.repeat(32),
    signatures: { id: 'aa'.repeat(70), publicKey: 'not-a-webauthn-proof' },
    type: 'webauthn',
    ...over,
  });
  const fake = ({ cached, idSignature }) => {
    const calls = { verify: 0 };
    const identities = {
      verifyIdentity: async () => cached,
      verify: async () => {
        calls.verify++;
        return idSignature;
      },
    };
    return { identities: withoutStaleIdentityCache(identities), calls };
  };

  test('keeps what OrbitDB accepts, without asking again', async () => {
    const { identities, calls } = fake({ cached: true, idSignature: false });
    expect(await identities.verifyIdentity(identity())).toBe(true);
    expect(calls.verify).toBe(0);
  });

  test('asks again only for a webauthn identity, and never takes one OrbitDB would refuse', async () => {
    expect(
      await fake({
        cached: false,
        idSignature: true,
      }).identities.verifyIdentity(identity({ type: 'publickey' }))
    ).toBe(false);
    expect(
      await fake({
        cached: false,
        idSignature: false,
      }).identities.verifyIdentity(identity())
    ).toBe(false);
    // Signed, but the key not bound to the DID by a passkey proof.
    expect(
      await fake({
        cached: false,
        idSignature: true,
      }).identities.verifyIdentity(identity())
    ).toBe(false);
  });

  test('refuses to wrap something that is not an Identities instance', () => {
    expect(() => withoutStaleIdentityCache({})).toThrow(/Identities/);
  });
});

test.describe("OrbitDB's signature cache", () => {
  /**
   * r and s from a DER-encoded ECDSA signature, as 32-byte hex each.
   * @param {string} der hex
   */
  function rsFromDer(der) {
    const bytes = Buffer.from(der, 'hex');
    // 0x30 len 0x02 rLen r 0x02 sLen s
    const rLen = bytes[3];
    const r = bytes.subarray(4, 4 + rLen);
    const sLen = bytes[5 + rLen];
    const sPart = bytes.subarray(6 + rLen, 6 + rLen + sLen);
    const toWord = (b) =>
      `0x${Buffer.from(b)
        .toString('hex')
        .replace(/^(00)+/, '')
        .padStart(64, '0')}`;
    return { r: toWord(r), s: toWord(sPart) };
  }

  /**
   * The second public key an ECDSA signature verifies under. secp256k1
   * signatures are recoverable: from (r, s) and the message hash come two
   * candidate keys, and the signature verifies under both. libp2p signs
   * SHA-256 of the message, so that is the hash to recover from. Keys are
   * compared in libp2p's raw form, compressed SEC1.
   */
  async function otherKeyFor(identity) {
    const { r, s } = rsFromDer(identity.signatures.id);
    const hash = `0x${createHash('sha256').update(identity.id).digest('hex')}`;
    const keys = [];
    for (const yParity of [0, 1]) {
      const uncompressed = await recoverPublicKey({
        hash,
        signature: { r, s, yParity },
      });
      const x = uncompressed.slice(4, 68);
      const yLast = Number.parseInt(uncompressed.slice(-2), 16);
      keys.push(`${yLast & 1 ? '03' : '02'}${x}`);
    }
    expect(keys).toContain(identity.publicKey);
    return keys.find((key) => key !== identity.publicKey);
  }

  test('a crafted identity cannot lock the victim out through it', async () => {
    const credential = await WebAuthnDIDProvider.createCredential({
      userId: 'victim',
      displayName: 'Victim',
    });
    const victim = await session(credential);

    // Built from nothing but the victim's public identity document: the
    // victim's DID and id signature, and the other key that signature
    // verifies under. Its proof is junk, so it fails the binding check —
    // but OrbitDB verifies the id signature first, and caches it.
    const poison = await Identity({
      id: victim.id,
      publicKey: await otherKeyFor(victim),
      type: victim.type,
      signatures: { id: victim.signatures.id, publicKey: 'not-a-proof' },
    });

    const plain = await orbitIdentities();
    const wrapped = withoutStaleIdentityCache(await orbitIdentities());
    expect(await plain.verifyIdentity(poison)).toBe(false);
    expect(await wrapped.verifyIdentity(poison)).toBe(false);

    // The cache is shared by the whole process. Up to 4.0.1 it was keyed by
    // the signature alone, and OrbitDB then refused the genuine identity;
    // 4.0.2 keys it by public key and signature, so the poison does not take.
    expect(await plain.verifyIdentity(victim)).toBe(true);
    expect(await wrapped.verifyIdentity(victim)).toBe(true);
  });

  test('the wrapper does not ask OrbitDB for the id signature', async () => {
    const credential = await WebAuthnDIDProvider.createCredential({
      userId: 'victim',
      displayName: 'Victim',
    });
    const victim = await session(credential);

    // An OrbitDB whose signature cache was poisoned as 4.0.1's could be: it
    // refuses the victim, and answers every id signature with no.
    const poisoned = await orbitIdentities();
    let asked = 0;
    poisoned.verifyIdentity = async () => false;
    poisoned.verify = async () => {
      asked += 1;
      return false;
    };
    withoutStaleIdentityCache(poisoned);

    // The wrapper checks the id signature and the proof itself.
    expect(await poisoned.verifyIdentity(victim)).toBe(true);
    expect(asked).toBe(0);
  });
});
