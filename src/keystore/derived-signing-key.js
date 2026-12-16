/**
 * @module DerivedSigningKey
 * @description
 * Derives the OrbitDB signing key deterministically from the passkey's PRF
 * output instead of letting the keystore generate a random one.
 *
 * `Identities.createIdentity` in `@orbitdb/core` does:
 *
 *     const privateKey = await keystore.getKey(id) || await keystore.createKey(id)
 *     const publicKey  = keystore.getPublic(privateKey)
 *     const idSignature = await signMessage(privateKey, id)
 *
 * `createKey` generates a random secp256k1 key, so `publicKey` and
 * `signatures.id` differ on every device even for the same passkey — one
 * identity document per device. Seeding the keystore with a PRF-derived key
 * before OrbitDB asks for it makes the key reproducible: the same passkey
 * yields the same `publicKey` and `signatures.id` everywhere, and a device
 * that loses its keystore derives the same key again rather than minting
 * another one. The document itself still differs per device:
 * `signatures.publicKey` is a WebAuthn assertion, made fresh where no stored
 * one exists, so each device holds a document of its own for the same key
 * (which is why `withoutStaleIdentityCache` exists).
 *
 * Needs no change to `@orbitdb/core` — it only has to happen before
 * `getKey(id)` is called, which `getId()` is.
 *
 * The key is secp256k1, the type `createKey` would have produced, unless the
 * provider is created with `signingKeyType: 'Ed25519'`. OrbitDB's keystore
 * reads the type from the raw key, so either signs and verifies unchanged.
 *
 * See issue #18, option 1.
 */
import { logger } from '@libp2p/logger';
import {
  generateKeyPairFromSeed,
  privateKeyFromRaw,
} from '@libp2p/crypto/keys';

import { CRYPTO_ALGORITHMS, KEY_TYPES } from '../constants.js';
import { buildCredentialRequestOptions } from '../webauthn/config.js';
import { prfInputForRelyingParty } from '../webauthn/prf-input.js';
import { hkdfSha256, sameBytes } from './prf-keys.js';
import { beforePasskeyCeremony } from '../passkey-steps.js';

const log = logger('orbitdb-identity-provider-webauthn-did:derived-key');

// Bumping this rotates every derived key, so treat it as a breaking change.
const DERIVATION_INFO = 'orbitdb-identity-provider-webauthn-did:signing-key:v1';

const SECP256K1_KEY_BYTES = 32;

/**
 * HKDF-SHA256 a 32-byte candidate from the PRF seed — the same HKDF that
 * `deriveSubkey` exposes, without its input checks, so this derivation accepts
 * exactly what it accepted before.
 * @param {Uint8Array} seed - PRF output.
 * @param {string} info - Domain separation string.
 * @returns {Promise<Uint8Array>} 32 bytes.
 */
function hkdf(seed, info) {
  return hkdfSha256(seed, info, SECP256K1_KEY_BYTES);
}

/**
 * Turn a PRF seed into a private key of the requested type, as the raw bytes
 * `keystore.addKey` takes.
 *
 * secp256k1: values outside the curve order are invalid. That is vanishingly
 * unlikely for a 256-bit hash, but retrying with a counter keeps the
 * derivation total and deterministic rather than probabilistic.
 *
 * Ed25519: every 32 bytes are a valid seed, so there is nothing to retry. The
 * key type is part of its info string, so the two derivations never share
 * key material, even for the same passkey and DID.
 *
 * @param {Uint8Array} seed - PRF output.
 * @param {string} did - Identity DID, mixed in for domain separation.
 * @param {string} [keyType='secp256k1'] - 'secp256k1' or 'Ed25519'.
 * @returns {Promise<Uint8Array>} The 32-byte secp256k1 scalar, or the 64-byte
 *   Ed25519 private key (seed ‖ public key) libp2p expects.
 */
export async function deriveSigningKeyBytes(
  seed,
  did,
  keyType = KEY_TYPES.SECP256K1
) {
  if (keyType === KEY_TYPES.ED25519) {
    const edSeed = await hkdf(seed, `${DERIVATION_INFO}:ed25519:${did}`);
    return (await generateKeyPairFromSeed(KEY_TYPES.ED25519, edSeed)).raw;
  }
  if (keyType !== KEY_TYPES.SECP256K1) {
    throw new Error(`unsupported signing key type: ${keyType}`);
  }
  for (let counter = 0; counter < 256; counter++) {
    const candidate = await hkdf(seed, `${DERIVATION_INFO}:${did}:${counter}`);
    try {
      privateKeyFromRaw(candidate);
      return candidate;
    } catch {
      log('derived scalar %d was not a valid secp256k1 key, retrying', counter);
    }
  }
  // Unreachable short of a broken hash.
  throw new Error('could not derive a valid secp256k1 key from the PRF seed');
}

/**
 * Ask the authenticator for the credential's PRF output.
 *
 * Returns null whenever a stable PRF output cannot be obtained — no stored
 * PRF input, no PRF support, or a refused assertion. Callers must treat null
 * as "carry on without a derived key" rather than as an error.
 *
 * @param {Object} credential - Stored WebAuthn credential info.
 * @param {Object} [options]
 * @param {string} [options.rpId] - Relying party id.
 * @returns {Promise<Uint8Array|null>} PRF output, or null.
 */
export async function getPrfOutput(credential, { rpId } = {}) {
  // A credential registered before #61 carries the random input it was made
  // with, and that input is the only one its authenticator answers the same
  // way twice. Without one, fall back to the input every device can compute
  // (#61): a credential registered since then was asked exactly that, so a
  // second device needs nothing from the first.
  const prfInput =
    credential?.prfInput ?? (await prfInputForRelyingParty(rpId));

  if (typeof navigator === 'undefined' || !navigator.credentials?.get) {
    log('no WebAuthn available; cannot derive a key');
    return null;
  }

  const rawCredentialId =
    credential.rawCredentialId instanceof Uint8Array
      ? credential.rawCredentialId
      : new Uint8Array(credential.rawCredentialId ?? []);

  await beforePasskeyCeremony('signing-key');
  try {
    const assertion = await navigator.credentials.get(
      buildCredentialRequestOptions({
        challenge: await crypto.subtle.digest(
          CRYPTO_ALGORITHMS.SHA_256,
          new TextEncoder().encode(DERIVATION_INFO)
        ),
        credentialId: rawCredentialId,
        rpId: rpId ?? globalThis.window?.location?.hostname,
        userVerification: 'required',
        extensions: { prf: { eval: { first: prfInput } } },
      })
    );

    // Another passkey's PRF output would derive another passkey's key, under
    // this DID: refused like an answer without PRF.
    const answered = assertion?.rawId ? new Uint8Array(assertion.rawId) : null;
    if (answered && !sameBytes(answered, rawCredentialId)) {
      log('another credential answered; no key derived from it');
      return null;
    }
    const results = assertion?.getClientExtensionResults?.()?.prf?.results;
    if (!results?.first) {
      log('authenticator returned no PRF output');
      return null;
    }
    return new Uint8Array(results.first);
  } catch (error) {
    log('PRF assertion failed: %s', error.message);
    return null;
  }
}

/**
 * Seed the keystore with a PRF-derived signing key for this DID.
 *
 * An existing key is never replaced. Overwriting one would change `publicKey`
 * and `signatures.id`, producing a second identity document for the same DID —
 * precisely what this is meant to avoid. Installs that already hold a random
 * key therefore keep it and stay on 0.4.0 behaviour, which is stable per
 * device; only fresh installs get a reproducible identity.
 *
 * @param {Object} params
 * @param {Object} params.keystore - OrbitDB keystore.
 * @param {string} params.did - Identity DID.
 * @param {Object} params.credential - Stored WebAuthn credential info.
 * @param {string} [params.rpId] - Relying party id.
 * @param {string} [params.keyType='secp256k1'] - Type of key to derive.
 * @param {Uint8Array} [params.seed] - A PRF output already read, e.g. by
 *   `readPrfOutput` while unlocking something else. When given, the passkey is
 *   not asked again: one touch serves the signing key and whatever else the
 *   application derives from the same answer.
 * @returns {Promise<'derived'|'existing'|'unavailable'>} What happened.
 */
export async function ensureDerivedSigningKey({
  keystore,
  did,
  credential,
  rpId,
  keyType = KEY_TYPES.SECP256K1,
  seed: prfSeed,
}) {
  if (!keystore || !did || !credential) return 'unavailable';

  try {
    const existing = await keystore.getKey(did);
    if (existing) {
      if (existing.type !== keyType) {
        // Still left alone: a key of the other type has history behind it,
        // and replacing it would mint a second document for the DID.
        log(
          'keystore already holds a %s key for this DID, not the requested %s; leaving it alone',
          existing.type,
          keyType
        );
      } else {
        log('keystore already holds a key for this DID; leaving it alone');
      }
      return 'existing';
    }
  } catch (error) {
    log('could not read the keystore: %s', error.message);
    return 'unavailable';
  }

  const seed =
    prfSeed instanceof Uint8Array
      ? prfSeed
      : await getPrfOutput(credential, { rpId });
  if (!seed) {
    log(
      'no PRF output; falling back to a keystore-generated key, so this identity is stable per device but not reproducible across devices'
    );
    return 'unavailable';
  }

  try {
    const privateKey = await deriveSigningKeyBytes(seed, did, keyType);
    await keystore.addKey(did, { privateKey });
    log('seeded the keystore with a PRF-derived %s signing key', keyType);
    return 'derived';
  } catch (error) {
    log('failed to seed the derived key: %s', error.message);
    return 'unavailable';
  }
}
