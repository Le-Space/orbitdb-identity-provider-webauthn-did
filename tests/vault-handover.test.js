/**
 * Handing a secret to another person or device: HPKE with X-Wing (#113).
 *
 * First the KEM itself, against the published test vectors of
 * draft-connolly-cfrg-xwing-kem-11: the package it comes from may change, the
 * vectors do not. Then the envelope: it opens for its reader, under its label,
 * in its slot, and nowhere else; it refuses to be changed; it refuses any
 * version but 2. The reference envelope was sealed when the format was set and
 * has to keep opening for as long as version 2 exists.
 */
import { test, expect } from '@playwright/test';
import { createHash } from 'node:crypto';
import { XWing } from '@hpke/hybridkem-x-wing';
import {
  deriveAgreementKey,
  sealFor,
  openSealed,
  HANDOVER_VERSION,
  HANDOVER_KEM,
  AGREEMENT_PUBLIC_KEY_BYTES,
  VaultError,
} from '../src/vault/handover.js';
import { XWING_DRAFT_11, REFERENCE } from './helpers/handover-fixtures.js';

const encode = (text) => new TextEncoder().encode(text);
const decode = (bytes) => new TextDecoder().decode(bytes);
const fromHex = (h) => Uint8Array.from(h.match(/../g), (b) => parseInt(b, 16));
const toHex = (bytes) => Buffer.from(new Uint8Array(bytes)).toString('hex');
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

const prfA = Uint8Array.from({ length: 32 }, (_, i) => 100 + i);
const prfB = Uint8Array.from({ length: 32 }, (_, i) => 200 - i);
const INFO = 'test/handover-agreement/v2';
const WHERE = { label: 'test/list-key', slot: 'list:zdpuA/epoch:3' };
const SECRET = encode('thirty-two bytes of a list key..');

/** Flip one bit of one base64url field, keeping it canonical base64url. */
function flipped(envelope, field, at) {
  const bytes = Uint8Array.from(
    atob(
      envelope[field].replace(/-/g, '+').replace(/_/g, '/') +
        '='.repeat((4 - (envelope[field].length % 4)) % 4)
    ),
    (c) => c.charCodeAt(0)
  );
  bytes[at] ^= 0x01;
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  const value = btoa(binary)
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
  return { ...envelope, [field]: value };
}

async function expectRefusal(promise, code) {
  const error = await promise.then(
    () => null,
    (e) => e
  );
  expect(error).toBeInstanceOf(VaultError);
  expect(error.code).toBe(code);
}

test.describe('X-Wing, as draft -11 publishes it', () => {
  for (const [index, vector] of XWING_DRAFT_11.entries()) {
    test(`test vector ${index}: keys, encapsulation and decapsulation`, async () => {
      const kem = new XWing();
      const pair = await kem.generateKeyPairDerand(fromHex(vector.seed));
      expect(toHex(await kem.serializePublicKey(pair.publicKey))).toBe(
        vector.pk
      );
      expect(toHex(await kem.serializePrivateKey(pair.privateKey))).toBe(
        vector.sk
      );

      const { enc, sharedSecret } = await kem.encap({
        recipientPublicKey: pair.publicKey,
        ekm: fromHex(vector.eseed),
      });
      expect(toHex(enc)).toBe(vector.ct);
      expect(toHex(sharedSecret)).toBe(vector.ss);

      const decapsulated = await kem.decap({
        enc: fromHex(vector.ct).buffer,
        recipientKey: pair.privateKey,
      });
      expect(toHex(decapsulated)).toBe(vector.ss);
    });
  }
});

test.describe('agreement keys', () => {
  test('one passkey and one info give one key, on every device', async () => {
    const first = await deriveAgreementKey(prfA, INFO);
    const again = await deriveAgreementKey(prfA.slice(), INFO);
    expect(first.publicKey).toHaveLength(AGREEMENT_PUBLIC_KEY_BYTES);
    expect(toHex(again.publicKey)).toBe(toHex(first.publicKey));

    const envelope = await sealFor(SECRET, first.publicKey, WHERE);
    expect(decode(await openSealed(envelope, again, WHERE))).toBe(
      decode(SECRET)
    );
  });

  test('another passkey or another info gives another key', async () => {
    const a = await deriveAgreementKey(prfA, INFO);
    const b = await deriveAgreementKey(prfB, INFO);
    const other = await deriveAgreementKey(prfA, 'test/other-agreement/v2');
    expect(toHex(b.publicKey)).not.toBe(toHex(a.publicKey));
    expect(toHex(other.publicKey)).not.toBe(toHex(a.publicKey));
  });

  test('refuses a PRF output too short or an empty info', async () => {
    await expect(
      deriveAgreementKey(new Uint8Array(16), INFO)
    ).rejects.toThrow();
    await expect(deriveAgreementKey(prfA, '')).rejects.toThrow();
  });
});

test.describe('envelopes', () => {
  test('open for their reader, under their label, in their slot', async () => {
    const reader = await deriveAgreementKey(prfA, INFO);
    const envelope = await sealFor(SECRET, reader.publicKey, WHERE);

    expect(Object.keys(envelope).sort()).toEqual(['ct', 'enc', 'kem', 'v']);
    expect(envelope.v).toBe(HANDOVER_VERSION);
    expect(envelope.kem).toBe(HANDOVER_KEM);
    expect(JSON.parse(JSON.stringify(envelope))).toEqual(envelope);

    expect(decode(await openSealed(envelope, reader, WHERE))).toBe(
      decode(SECRET)
    );
    // The private key alone is enough.
    expect(decode(await openSealed(envelope, reader.privateKey, WHERE))).toBe(
      decode(SECRET)
    );
  });

  test('are new each time: the same bytes sealed twice look unrelated', async () => {
    const reader = await deriveAgreementKey(prfA, INFO);
    const one = await sealFor(SECRET, reader.publicKey, WHERE);
    const two = await sealFor(SECRET, reader.publicKey, WHERE);
    expect(one.enc).not.toBe(two.enc);
    expect(one.ct).not.toBe(two.ct);
  });

  test('do not open for anyone else', async () => {
    const reader = await deriveAgreementKey(prfA, INFO);
    const stranger = await deriveAgreementKey(prfB, INFO);
    const sameUserOtherPurpose = await deriveAgreementKey(
      prfA,
      'test/other-agreement/v2'
    );
    const envelope = await sealFor(SECRET, reader.publicKey, WHERE);

    await expectRefusal(
      openSealed(envelope, stranger, WHERE),
      'HANDOVER_LOCKED'
    );
    await expectRefusal(
      openSealed(envelope, sameUserOtherPurpose, WHERE),
      'HANDOVER_LOCKED'
    );
  });

  test('moved to another slot, or presented under another label, do not open', async () => {
    const reader = await deriveAgreementKey(prfA, INFO);
    const envelope = await sealFor(SECRET, reader.publicKey, WHERE);

    await expectRefusal(
      openSealed(envelope, reader, { ...WHERE, slot: 'list:zdpuA/epoch:4' }),
      'HANDOVER_LOCKED'
    );
    await expectRefusal(
      openSealed(envelope, reader, { ...WHERE, slot: 'list:zdpuB/epoch:3' }),
      'HANDOVER_LOCKED'
    );
    await expectRefusal(
      openSealed(envelope, reader, { ...WHERE, label: 'test/vault-key' }),
      'HANDOVER_LOCKED'
    );
  });

  test('changed in any byte, do not open', async () => {
    const reader = await deriveAgreementKey(prfA, INFO);
    const envelope = await sealFor(SECRET, reader.publicKey, WHERE);

    // ML-KEM part, X25519 part, ciphertext body, tag.
    for (const [field, at] of [
      ['enc', 0],
      ['enc', 1100],
      ['ct', 0],
      ['ct', SECRET.length + 15],
    ]) {
      await expectRefusal(
        openSealed(flipped(envelope, field, at), reader, WHERE),
        'HANDOVER_LOCKED'
      );
    }
  });

  test('refuse any version but 2, version 1 included', async () => {
    const reader = await deriveAgreementKey(prfA, INFO);
    const envelope = await sealFor(SECRET, reader.publicKey, WHERE);

    for (const changed of [
      { ...envelope, v: 1 },
      { ...envelope, v: 3 },
      { ...envelope, v: '2' },
      { ...envelope, kem: 'x25519' },
      { ...envelope, kem: 'X-Wing' },
      {
        v: 1,
        alg: 'x25519-hkdf-aes-gcm',
        epk: 'AAAA',
        nonce: 'AAAA',
        ct: envelope.ct,
      },
    ]) {
      await expectRefusal(
        openSealed(changed, reader, WHERE),
        'HANDOVER_UNSUPPORTED'
      );
    }
  });

  test('refuse what is not an envelope', async () => {
    const reader = await deriveAgreementKey(prfA, INFO);
    const envelope = await sealFor(SECRET, reader.publicKey, WHERE);

    for (const malformed of [
      null,
      'a string',
      [envelope],
      { ...envelope, nonce: 'AAAA' },
      { v: 2, kem: 'x-wing', enc: envelope.enc },
      { ...envelope, enc: envelope.enc.slice(0, -4) },
      { ...envelope, enc: `${envelope.enc}==` },
      { ...envelope, enc: envelope.enc.replace(/-/g, '+') + '+' },
      { ...envelope, ct: 'AAAA' },
      { ...envelope, ct: 42 },
    ]) {
      await expectRefusal(
        openSealed(malformed, reader, WHERE),
        'HANDOVER_MALFORMED'
      );
    }
  });

  test('refuse input that is not what it should be, before any work', async () => {
    const reader = await deriveAgreementKey(prfA, INFO);
    await expect(
      sealFor(new Uint8Array(0), reader.publicKey, WHERE)
    ).rejects.toThrow(TypeError);
    await expect(sealFor('text', reader.publicKey, WHERE)).rejects.toThrow(
      TypeError
    );
    await expect(
      sealFor(SECRET, reader.publicKey.subarray(0, 1184), WHERE)
    ).rejects.toThrow(TypeError);
    await expect(
      sealFor(SECRET, reader.publicKey, { label: 'x' })
    ).rejects.toThrow(TypeError);
    await expect(
      sealFor(SECRET, reader.publicKey, { slot: 'x' })
    ).rejects.toThrow(TypeError);
    await expect(sealFor(SECRET, reader.publicKey)).rejects.toThrow(TypeError);

    const envelope = await sealFor(SECRET, reader.publicKey, WHERE);
    await expect(openSealed(envelope, reader.publicKey, WHERE)).rejects.toThrow(
      TypeError
    );
    await expect(openSealed(envelope, {}, WHERE)).rejects.toThrow(TypeError);
    await expect(
      openSealed(envelope, reader, { label: '', slot: 'x' })
    ).rejects.toThrow(TypeError);
  });

  test('refuse a public key X-Wing does not accept', async () => {
    // ML-KEM checks that every coefficient of the encapsulation key is below q.
    const broken = new Uint8Array(AGREEMENT_PUBLIC_KEY_BYTES).fill(0xff);
    await expectRefusal(sealFor(SECRET, broken, WHERE), 'HANDOVER_KEY_INVALID');
  });
});

test.describe('the reference envelope', () => {
  test('its key still derives, and it still opens', async () => {
    const reader = await deriveAgreementKey(
      REFERENCE.prfOutput,
      REFERENCE.info
    );
    expect(sha256(reader.publicKey)).toBe(REFERENCE.publicKeySha256);
    const opened = await openSealed(
      REFERENCE.envelope,
      reader,
      REFERENCE.where
    );
    expect(decode(opened)).toBe(REFERENCE.plaintext);
  });

  test('it still refuses another slot', async () => {
    const reader = await deriveAgreementKey(
      REFERENCE.prfOutput,
      REFERENCE.info
    );
    await expectRefusal(
      openSealed(REFERENCE.envelope, reader, {
        ...REFERENCE.where,
        slot: 'list:zdpuExample/epoch:1',
      }),
      'HANDOVER_LOCKED'
    );
  });
});
