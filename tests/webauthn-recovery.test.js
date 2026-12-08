/**
 * Restoring the identity on a device that has stored nothing (#61).
 *
 * The device that registered keeps the credential's public key and the PRF
 * input; a second device holding the same passkey has neither. These tests
 * play that second device: they touch the authenticator twice and ask whether
 * what comes back is the same identity, byte for byte.
 *
 * Measured on hardware first — one YubiKey, a Galaxy Fold 5 and a Galaxy A57,
 * 2026-09-19: same PRF value, the same DID recovered from two signatures, the
 * same derived signing key. What is machine-checkable of that runs here.
 */
import { test, expect } from '@playwright/test';

import {
  createMockAuthenticator,
  installMockAuthenticator,
} from './helpers/mock-authenticator.js';
import { prfInputForRelyingParty } from '../src/webauthn/prf-input.js';
import {
  recoverPublicKey,
  recoverPublicKeyCandidates,
} from '../src/webauthn/recovery.js';
import { restoreIdentityFromAuthenticator } from '../src/webauthn/restore.js';
import { deriveSigningKeyBytes } from '../src/keystore/derived-signing-key.js';
import { WebAuthnDIDProvider } from '../src/webauthn/provider.js';
import { PrfUnavailableError } from '../src/errors.js';
import { Identities, MemoryStorage, useIdentityProvider } from '@orbitdb/core';
import { OrbitDBWebAuthnIdentityProviderFunction } from '../src/keystore/provider.js';
import { createSessionKeystore } from '../src/keystore/session-keystore.js';
import { deriveSubkey, readPrfOutput } from '../src/vault/index.js';
import { KEY_TYPES } from '../src/constants.js';

const hex = (bytes) =>
  [...new Uint8Array(bytes)]
    .map((byte) => byte.toString(16).padStart(2, '0'))
    .join('');

/**
 * Keep every answer the authenticator gives, as the page receives it, so a
 * test can hold what restore returns against what was actually said.
 */
function recordAnswers(authenticator) {
  const answers = [];
  const get = authenticator.navigator.credentials.get;
  authenticator.navigator.credentials.get = async (options) => {
    const answer = await get(options);
    answers.push(answer);
    return answer;
  };
  return answers;
}

/** The PRF output an answer carries, if it carries one. */
const prfOf = (answer) =>
  answer.getClientExtensionResults().prf?.results?.first;

/** A touch: what `navigator.credentials.get()` gives a page. */
const touch = (extensions) =>
  globalThis.navigator.credentials.get({
    publicKey: {
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      userVerification: 'required',
      ...(extensions ? { extensions } : {}),
    },
  });

test.describe('recovering the public key from assertions', () => {
  let authenticator;
  let restore;

  test.beforeEach(async () => {
    authenticator = await createMockAuthenticator({ rpId: 'localhost' });
    restore = installMockAuthenticator(authenticator);
  });

  test.afterEach(() => restore?.());

  test('two touches give back the key registration handed out', async () => {
    const credential = await WebAuthnDIDProvider.createCredential({
      userId: 'someone',
      domain: 'localhost',
    });

    const recovered = await recoverPublicKey(await touch(), await touch());

    expect(hex(recovered.x)).toBe(hex(credential.publicKey.x));
    expect(hex(recovered.y)).toBe(hex(credential.publicKey.y));
    // And therefore the same DID, which is the point of recovering it at all.
    expect(await WebAuthnDIDProvider.createDID({ publicKey: recovered })).toBe(
      await WebAuthnDIDProvider.createDID(credential)
    );
  });

  test('one touch is not enough, and that is why there are two', async () => {
    await WebAuthnDIDProvider.createCredential({
      userId: 'someone',
      domain: 'localhost',
    });

    // A signature admits two keys. Nothing in the assertion says which.
    expect(await recoverPublicKeyCandidates(await touch())).toHaveLength(2);
  });

  test('two different credentials never settle on one key', async () => {
    await WebAuthnDIDProvider.createCredential({
      userId: 'someone',
      domain: 'localhost',
    });
    const mine = await touch();

    const otherKey = await createMockAuthenticator({ rpId: 'localhost' });
    const restoreOther = installMockAuthenticator(otherKey);
    await WebAuthnDIDProvider.createCredential({
      userId: 'somebody else',
      domain: 'localhost',
    });
    const theirs = await touch();
    restoreOther();

    await expect(recoverPublicKey(mine, theirs)).rejects.toThrow(
      /do not share a public key/
    );
  });

  test('a signature that is not ES256 is refused rather than guessed at', async () => {
    await WebAuthnDIDProvider.createCredential({
      userId: 'someone',
      domain: 'localhost',
    });
    const assertion = await touch();
    const response = {
      authenticatorData: assertion.response.authenticatorData,
      clientDataJSON: assertion.response.clientDataJSON,
      signature: new Uint8Array(64), // r = s = 0: no ECDSA signature has that
    };

    await expect(recoverPublicKeyCandidates(response)).rejects.toThrow(
      /not an ES256 signature/
    );
  });
});

test.describe('the identity a second device gets back', () => {
  let authenticator;
  let restore;

  test.beforeEach(async () => {
    authenticator = await createMockAuthenticator({ rpId: 'localhost' });
    restore = installMockAuthenticator(authenticator);
  });

  test.afterEach(() => restore?.());

  test('is the same DID and the same signing key, with nothing stored', async () => {
    // The device that registered. Everything it keeps stays on this side of
    // the test; the restore below is given none of it.
    const credential = await WebAuthnDIDProvider.createCredential({
      userId: 'someone',
      domain: 'localhost',
    });
    const registeredDid = await WebAuthnDIDProvider.createDID(credential);

    const restored = await restoreIdentityFromAuthenticator({
      rpId: 'localhost',
    });

    expect(restored.did).toBe(registeredDid);

    // The signing key is what makes it a *writing* identity rather than a
    // lookalike: derived from the PRF output with the DID mixed in.
    const prfOutput = (
      await touch({
        prf: { eval: { first: await prfInputForRelyingParty('localhost') } },
      })
    ).getClientExtensionResults().prf.results.first;
    expect(hex(restored.signingKey)).toBe(
      hex(await deriveSigningKeyBytes(new Uint8Array(prfOutput), registeredDid))
    );
  });

  test('takes two touches of the authenticator, not one', async () => {
    await WebAuthnDIDProvider.createCredential({
      userId: 'someone',
      domain: 'localhost',
    });
    const before = authenticator.state.assertions;

    const touches = [];
    await restoreIdentityFromAuthenticator({
      rpId: 'localhost',
      onTouch: (step) => touches.push(step.touch),
    });

    expect(authenticator.state.assertions - before).toBe(2);
    expect(touches).toEqual([1, 2]);
  });

  test('returns the PRF output the first touch answered, without asking again', async () => {
    await WebAuthnDIDProvider.createCredential({
      userId: 'someone',
      domain: 'localhost',
    });
    const answers = recordAnswers(authenticator);
    const evaluated = authenticator.state.prfEvals;

    const restored = await restoreIdentityFromAuthenticator({
      rpId: 'localhost',
    });

    // The same two touches as before: the first asks for PRF, the second
    // only signs. Returning the output costs the authenticator nothing.
    expect(answers).toHaveLength(2);
    expect(prfOf(answers[0])).toBeDefined();
    expect(prfOf(answers[1])).toBeUndefined();
    expect(authenticator.state.prfEvals - evaluated).toBe(1);

    expect(restored.prfOutput).toBeInstanceOf(Uint8Array);
    expect(restored.prfOutput).toHaveLength(32);
    expect(hex(restored.prfOutput)).toBe(hex(prfOf(answers[0])));
  });

  for (const signingKeyType of [KEY_TYPES.SECP256K1, KEY_TYPES.ED25519]) {
    test(`its ${signingKeyType} signing key is still the one derived from that output`, async () => {
      const credential = await WebAuthnDIDProvider.createCredential({
        userId: 'someone',
        domain: 'localhost',
      });
      const registeredDid = await WebAuthnDIDProvider.createDID(credential);

      const restored = await restoreIdentityFromAuthenticator({
        rpId: 'localhost',
        signingKeyType,
      });

      expect(hex(restored.signingKey)).toBe(
        hex(
          await deriveSigningKeyBytes(
            restored.prfOutput,
            registeredDid,
            signingKeyType
          )
        )
      );
    });
  }

  test('gives an application the keys it derived on its first start', async () => {
    // The device that registered reads the output itself, as an application
    // does on a first start, and derives a key of its own from it.
    const credential = await WebAuthnDIDProvider.createCredential({
      userId: 'someone',
      domain: 'localhost',
    });
    const info = 'example-app/list-key-agreement/v1';
    const atFirstStart = await deriveSubkey(
      await readPrfOutput(credential, { rpId: 'localhost' }),
      info
    );

    // The device that has nothing: two touches, and the same key from them.
    const before = authenticator.state.assertions;
    const restored = await restoreIdentityFromAuthenticator({
      rpId: 'localhost',
    });
    const afterRestore = await deriveSubkey(restored.prfOutput, info);

    expect(hex(afterRestore)).toBe(hex(atFirstStart));
    expect(authenticator.state.assertions - before).toBe(2);
  });

  test('is refused when the authenticator has no PRF, never substituted', async () => {
    restore?.();
    const noPrf = await createMockAuthenticator({
      rpId: 'localhost',
      supportsPrf: false,
    });
    restore = installMockAuthenticator(noPrf);
    await WebAuthnDIDProvider.createCredential({
      userId: 'someone',
      domain: 'localhost',
    });

    await expect(
      restoreIdentityFromAuthenticator({ rpId: 'localhost' })
    ).rejects.toThrow(PrfUnavailableError);
  });
});

test.describe('the PRF input', () => {
  test('is the same on every device, and different per relying party', async () => {
    const here = await prfInputForRelyingParty('example.org');
    const again = await prfInputForRelyingParty('example.org');
    const elsewhere = await prfInputForRelyingParty('example.net');

    expect(hex(here)).toBe(hex(again));
    expect(hex(here)).not.toBe(hex(elsewhere));
    expect(here).toHaveLength(32);
  });
});

test.describe('createDID', () => {
  test('refuses a key it cannot encode instead of inventing an identifier', async () => {
    // What stood here built a "base58-like" string out of the coordinates: it
    // looked like a DID, was not `did:key`, and nothing else would ever
    // compute it — an identity that fails silently at registration.
    await expect(
      WebAuthnDIDProvider.createDID({
        publicKey: { x: new Uint8Array(4), y: new Uint8Array(4) },
      })
    ).rejects.toThrow(/could not encode the public key/);
  });
});

test.describe('the step after restore: handing the identity to OrbitDB', () => {
  // What a second device does next, and what no test reached before 0.7.0:
  // on two phones on 21 September it touched the key a third time and threw.
  let authenticator;
  let restore;

  test.beforeEach(async () => {
    authenticator = await createMockAuthenticator({ rpId: 'localhost' });
    restore = installMockAuthenticator(authenticator);
    try {
      useIdentityProvider(OrbitDBWebAuthnIdentityProviderFunction);
    } catch {
      // registered by an earlier test
    }
  });

  test.afterEach(() => restore?.());

  /** A device with nothing but the authenticator and OrbitDB. */
  async function identityFrom(webauthnCredential, options = {}) {
    const keystore = await createSessionKeystore();
    const identities = await Identities({
      keystore,
      storage: await MemoryStorage(),
    });
    const identity = await identities.createIdentity({
      provider: OrbitDBWebAuthnIdentityProviderFunction({
        webauthnCredential,
        signingKeyType: 'secp256k1',
        ...options,
      }),
    });
    return { identity, identities, keystore };
  }

  /** The WebAuthn envelope OrbitDB keeps in the identity document. */
  const envelope = (identity) =>
    JSON.parse(
      new TextDecoder().decode(
        WebAuthnDIDProvider.base64urlToArrayBuffer(
          identity.signatures.publicKey
        )
      )
    );

  test('takes the credential restore returns as it is, and signs with it', async () => {
    await WebAuthnDIDProvider.createCredential({
      userId: 'someone',
      domain: 'localhost',
    });
    const restored = await restoreIdentityFromAuthenticator({
      rpId: 'localhost',
    });

    expect(typeof restored.credentialId).toBe('string');
    expect(restored.rawCredentialId).toBeInstanceOf(Uint8Array);

    const { identity, identities, keystore } = await identityFrom(
      restored.credential
    );
    expect(identity.id).toBe(restored.did);
    expect(await identities.verifyIdentity(identity)).toBe(true);
    expect(envelope(identity).credentialId).toBe(restored.credentialId);
    await keystore.close();
  });

  test('handed the PRF output restore returned, the provider does not read it again', async () => {
    await WebAuthnDIDProvider.createCredential({
      userId: 'someone',
      domain: 'localhost',
    });
    const restored = await restoreIdentityFromAuthenticator({
      rpId: 'localhost',
    });

    // With it, the identity signature is the only touch left.
    let before = { ...authenticator.state };
    const { identity, identities, keystore } = await identityFrom(
      restored.credential,
      { prfOutput: restored.prfOutput }
    );
    expect(authenticator.state.prfEvals - before.prfEvals).toBe(0);
    expect(authenticator.state.assertions - before.assertions).toBe(1);
    expect(identity.id).toBe(restored.did);
    expect(await identities.verifyIdentity(identity)).toBe(true);
    await keystore.close();

    // Without it, the provider reads the PRF output a second time on its way
    // to the signing key: one touch more for an answer restore already had.
    // The identity proof made above is stored by now and reused, since the
    // signing key is the same, so that read is the only touch here.
    before = { ...authenticator.state };
    const asked = await identityFrom(restored.credential);
    expect(authenticator.state.prfEvals - before.prfEvals).toBe(1);
    expect(authenticator.state.assertions - before.assertions).toBe(1);
    // The same signing key either way, so the same identity document.
    expect(asked.identity.publicKey).toBe(identity.publicKey);
    await asked.keystore.close();
  });

  test('a credential that brings only its bytes still signs, and names itself', async () => {
    // How an application passed 0.6.0's restore on: the bytes as
    // rawCredentialId, no text. It got through the touch and then threw in a
    // debug line, `credentialId.substring` on undefined.
    await WebAuthnDIDProvider.createCredential({
      userId: 'someone',
      domain: 'localhost',
    });
    const restored = await restoreIdentityFromAuthenticator({
      rpId: 'localhost',
    });
    const bytes = new Uint8Array(
      restored.rawCredentialId ?? restored.credentialId
    );

    const { identity, identities, keystore } = await identityFrom({
      rawCredentialId: bytes,
      publicKey: restored.publicKey,
      prfInput: restored.prfInput,
    });
    expect(await identities.verifyIdentity(identity)).toBe(true);
    expect(envelope(identity).credentialId).toBe(
      WebAuthnDIDProvider.arrayBufferToBase64url(bytes)
    );
    await keystore.close();
  });
});

test.describe('an application with a PRF input of its own (related origins)', () => {
  // Two applications on different origins may share one relying party id
  // through WebAuthn related origins. With the input fixed per relying party
  // they would ask the same passkey the same question and derive from the
  // same answer. Each passes its own instead.
  const SHARED_RP = 'localhost';
  let authenticator;
  let restore;
  let asked;

  test.beforeEach(async () => {
    authenticator = await createMockAuthenticator({ rpId: SHARED_RP });
    restore = installMockAuthenticator(authenticator);
    asked = [];
    for (const kind of ['create', 'get']) {
      const original = authenticator.navigator.credentials[kind];
      authenticator.navigator.credentials[kind] = (options) => {
        asked.push({ kind, eval: options?.publicKey?.extensions?.prf?.eval });
        return original(options);
      };
    }
  });

  test.afterEach(() => restore?.());

  test('createCredential asks with it and keeps it on the credential', async () => {
    const own = await prfInputForRelyingParty('app-b.example');
    const credential = await WebAuthnDIDProvider.createCredential({
      userId: 'someone',
      domain: SHARED_RP,
      prfInput: own,
    });

    expect(hex(asked[0].eval.first)).toBe(hex(own));
    expect(hex(credential.prfInput)).toBe(hex(own));
    // …and readPrfOutput, given the credential, asks with it too.
    await readPrfOutput(credential, { rpId: SHARED_RP });
    expect(hex(asked.at(-1).eval.first)).toBe(hex(own));
  });

  test('without it, nothing changes: the relying party’s input, as before', async () => {
    const credential = await WebAuthnDIDProvider.createCredential({
      userId: 'someone',
      domain: SHARED_RP,
    });
    const shared = await prfInputForRelyingParty(SHARED_RP);
    expect(hex(asked[0].eval.first)).toBe(hex(shared));
    expect(hex(credential.prfInput)).toBe(hex(shared));

    const restored = await restoreIdentityFromAuthenticator({
      rpId: SHARED_RP,
    });
    expect(hex(asked.at(-2).eval.first)).toBe(hex(shared));
    expect(hex(restored.prfInput)).toBe(hex(shared));
  });

  test('restore asks with it, returns it, and gets an answer unrelated to the other app’s', async () => {
    const own = await prfInputForRelyingParty('app-b.example');
    const credential = await WebAuthnDIDProvider.createCredential({
      userId: 'someone',
      domain: SHARED_RP,
      prfInput: own,
    });
    const registeredDid = await WebAuthnDIDProvider.createDID(credential);

    const mine = await restoreIdentityFromAuthenticator({
      rpId: SHARED_RP,
      prfInput: own,
    });
    // The first touch asked with the app's input; the second only signs.
    expect(hex(asked.at(-2).eval.first)).toBe(hex(own));
    expect(asked.at(-1).eval).toBeUndefined();
    expect(hex(mine.prfInput)).toBe(hex(own));
    expect(hex(mine.credential.prfInput)).toBe(hex(own));
    expect(mine.did).toBe(registeredDid);

    // The same passkey, asked as the app that owns the relying party asks.
    const theirs = await restoreIdentityFromAuthenticator({ rpId: SHARED_RP });

    // One passkey, one DID – and two unrelated root secrets and signing keys.
    expect(theirs.did).toBe(mine.did);
    expect(hex(theirs.prfOutput)).not.toBe(hex(mine.prfOutput));
    expect(hex(theirs.signingKey)).not.toBe(hex(mine.signingKey));
    const info = 'example-app/db-key/v1';
    expect(hex(await deriveSubkey(theirs.prfOutput, info))).not.toBe(
      hex(await deriveSubkey(mine.prfOutput, info))
    );

    // The app's restore gives the same answer as its own first start.
    expect(hex(mine.prfOutput)).toBe(
      hex(await readPrfOutput(credential, { rpId: SHARED_RP }))
    );
  });

  test('an ArrayBuffer is taken as its bytes', async () => {
    const own = await prfInputForRelyingParty('app-b.example');
    const credential = await WebAuthnDIDProvider.createCredential({
      userId: 'someone',
      domain: SHARED_RP,
      prfInput: own.buffer.slice(0),
    });
    expect(credential.prfInput).toBeInstanceOf(Uint8Array);
    expect(hex(credential.prfInput)).toBe(hex(own));
  });

  for (const [what, value] of [
    ['an empty input', new Uint8Array(0)],
    ['a string', 'app-b.example'],
    ['a number array', [1, 2, 3]],
  ]) {
    test(`${what} is refused before any prompt`, async () => {
      await expect(
        WebAuthnDIDProvider.createCredential({
          userId: 'someone',
          domain: SHARED_RP,
          prfInput: value,
        })
      ).rejects.toThrow(TypeError);
      await expect(
        restoreIdentityFromAuthenticator({ rpId: SHARED_RP, prfInput: value })
      ).rejects.toThrow(TypeError);
      expect(asked).toHaveLength(0);
    });
  }
});
