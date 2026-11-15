/**
 * OrbitDB's verified-identity cache keyed by the wrong thing, worked around.
 *
 * `Identities.verifyIdentity` (@orbitdb/core 4) remembers a verified identity
 * under `signatures.id` and, on a hit, answers `isEqual(identity, cached)`.
 * With this provider the PRF-derived signing key gives the *same*
 * `signatures.id` in every session of a passkey, while `signatures.publicKey`
 * — the WebAuthn assertion that binds the key to the DID — is new per session.
 * So once one session's identity is in the cache, every other session of the
 * same passkey is refused: "Could not append entry: Key … is not allowed to
 * write to the log". Whichever session's entries are verified first owns the
 * cache: after a join (a restore from backup), after a sync (a peer that held
 * the list), or simply the browser's own earlier entries coming back.
 *
 * Seen in Le-Space/belege's restore (belege#259) and in simple-todo's
 * archived01 (a phone restoring a laptop's archive, Le-Space/simple-todo#79).
 * Upstream: orbitdb/orbitdb#1258. The right fix is a cache keyed by identity
 * hash; until OrbitDB has it, this is the provider's own answer, so that no
 * application has to carry a copy.
 *
 * Where OrbitDB says no, an identity of this provider is checked again the way
 * an uncached one would be: the shape (`isIdentity`), the id signature over
 * the public key, and this provider's binding of the key to the DID
 * (`verifyIdentity`, the check GHSA-326j-4cc3-4rrg added). Other providers'
 * identities, and anything that fails those checks, stay refused.
 *
 * The id signature is checked directly, not through `identities.verify`,
 * because that goes through a second cache with the same flaw. @orbitdb/core's
 * `verifyMessage` keeps one LRU for the whole process, keyed by the signature
 * alone, and on a hit answers whether the public key is the one it stored. An
 * ECDSA signature over secp256k1 verifies under two public keys — the signer's
 * and a second one recoverable from the signature itself. So anyone who has
 * seen a victim's identity can build an identity with the victim's
 * `signatures.id` and that second key: it fails the binding check and is
 * refused, but not before its id signature verified and went into the cache
 * under the wrong key. From then on the victim's own id signature is a cache
 * hit with a different key, and every identity of the victim is refused —
 * through this wrapper too, while it still asked that cache — until the page
 * reloads.
 */
import { publicKeyFromRaw } from '@libp2p/crypto/keys';

import { OrbitDBWebAuthnIdentityProviderFunction } from './provider.js';

/**
 * OrbitDB's own shape check (`identities/identity.js`, `isIdentity`), kept
 * here rather than imported: this file is reachable from the `./keystore`
 * entry, which does not load `@orbitdb/core` at import time — the peer
 * dependency is the application's, and @orbitdb/core 4.0.0 cannot even be
 * imported from a bare install (it uses `it-drain` without declaring it).
 *
 * @param {any} identity
 */
function isIdentity(identity) {
  return Boolean(
    identity &&
    identity.id &&
    identity.hash &&
    identity.bytes &&
    identity.publicKey &&
    identity.signatures &&
    identity.signatures.id &&
    identity.signatures.publicKey &&
    identity.type
  );
}

/**
 * @param {string} hex
 * @returns {Uint8Array}
 */
function hexToBytes(hex) {
  if (
    typeof hex !== 'string' ||
    hex.length % 2 !== 0 ||
    /[^0-9a-f]/i.test(hex)
  ) {
    throw new TypeError('not a hex string');
  }
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i += 1) {
    bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

/**
 * Whether `signature` (hex) is `publicKey`'s (hex, a libp2p raw key) over the
 * UTF-8 of `data` — what @orbitdb/core's `verifyMessage` decides, without its
 * cache. Never throws.
 *
 * @param {string} signature
 * @param {string} publicKey
 * @param {string} data
 * @returns {Promise<boolean>}
 */
async function verifyWithoutCache(signature, publicKey, data) {
  try {
    const key = publicKeyFromRaw(hexToBytes(publicKey));
    return Boolean(
      await key.verify(new TextEncoder().encode(data), hexToBytes(signature))
    );
  } catch {
    return false;
  }
}

/**
 * Wrap an `Identities` instance so that another session of the same passkey
 * is verified rather than refused. Idempotent in effect; wrapping twice only
 * checks twice.
 *
 * @template {{ verifyIdentity: (identity: any) => Promise<boolean>, verify: (signature: string, publicKey: string, data: string) => Promise<boolean> }} T
 * @param {T} identities - from `Identities(...)` (or `createIdentities` below)
 * @returns {T} the same instance, its `verifyIdentity` replaced
 */
export function withoutStaleIdentityCache(identities) {
  if (
    !identities ||
    typeof identities.verifyIdentity !== 'function' ||
    typeof identities.verify !== 'function'
  ) {
    throw new TypeError(
      'withoutStaleIdentityCache needs an OrbitDB Identities instance (verifyIdentity, verify)'
    );
  }
  const cached = identities.verifyIdentity;
  identities.verifyIdentity = async (identity) => {
    if (await cached(identity)) return true;
    if (
      !isIdentity(identity) ||
      identity.type !== OrbitDBWebAuthnIdentityProviderFunction.type
    ) {
      return false;
    }
    const { id, publicKey, signatures } = identity;
    if (!(await verifyWithoutCache(signatures.id, publicKey, id))) return false;
    return OrbitDBWebAuthnIdentityProviderFunction.verifyIdentity(identity);
  };
  return identities;
}

/**
 * `Identities(options)` from @orbitdb/core, already wrapped: what an
 * application that builds identities for a passkey should call. The peer
 * dependency is loaded when this is called, not when the module is.
 *
 * @param {Record<string, unknown>} [options] - `{ ipfs, keystore, storage, path }`, as OrbitDB takes them
 */
export async function createIdentities(options) {
  const { Identities } = await import('@orbitdb/core');
  return withoutStaleIdentityCache(await Identities(options));
}
