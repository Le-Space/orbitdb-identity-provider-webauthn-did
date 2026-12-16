/**
 * @module Handover
 * @description
 * Handing a secret to one other person or device, sealed so that only they
 * open it, and sealed so that a quantum computer later does not open it either
 * (#113).
 *
 * Each reader derives an agreement key from their passkey's PRF output
 * (`deriveAgreementKey`) and publishes its public half, 1216 bytes, where
 * senders look for it. A sender seals bytes, typically a list key or a vault
 * key, to that public key (`sealFor`). The reader opens the envelope with
 * their own agreement key (`openSealed`). The private half is never stored:
 * the same passkey derives the same key on every device.
 *
 * The construction is HPKE (RFC 9180) in base mode with X-Wing as its KEM
 * (draft-connolly-cfrg-xwing-kem, HPKE KEM id 0x647a), HKDF-SHA256 and
 * AES-256-GCM. X-Wing combines ML-KEM-768 with X25519, so an attacker has to
 * break both. Whoever keeps a copy of an envelope today cannot open it with a
 * quantum computer later, which is what a key hand-over by X25519 alone
 * allows ("record now, decrypt later").
 *
 * The label goes into HPKE's `info`, the slot into the associated data. An
 * envelope opens only under the label and the slot it was sealed for, so a
 * copy moved to another place, or presented as meant for something else,
 * does not open.
 *
 * Format, version 2:
 *
 *     { "v": 2, "kem": "x-wing", "enc": "<1120 bytes, base64url>", "ct": "<base64url>" }
 *
 * `enc` is X-Wing's ciphertext, `ct` the AEAD ciphertext with its tag. Both
 * are unpadded base64url. Nothing else is part of an envelope, and anything
 * else in one is refused. Version 1 is what applications built by hand before
 * this existed (X25519, HKDF, AES-GCM); it is theirs to read, and an envelope
 * with `"v": 1` is refused here as unsupported.
 *
 * What it does not do:
 * - The private key is in JavaScript memory while it is derived and while an
 *   envelope is opened. X-Wing runs in JavaScript (`mlkem`, and the X25519 of
 *   `@hpke/common`); only HKDF and AES-GCM run through WebCrypto. An X25519
 *   key from WebCrypto can be non-extractable, this one cannot.
 * - Signatures are untouched: the passkey's own, the identity's, a wallet's.
 * - What was sealed by X25519 alone before stays openable for a quantum
 *   computer, wherever a copy of it is kept.
 * - Who holds a copy of what stays as visible as it was.
 */
import { Aes256Gcm, CipherSuite, HkdfSha256 } from '@hpke/core';
import { XWing } from '@hpke/hybridkem-x-wing';
import { ERROR_CODES, VaultError } from '../errors.js';
import { deriveSubkey } from './prf-keys.js';

/** The envelope version this module writes and reads. */
export const HANDOVER_VERSION = 2;
/** The KEM named in an envelope. */
export const HANDOVER_KEM = 'x-wing';
/** Bytes in an agreement key's public half. */
export const AGREEMENT_PUBLIC_KEY_BYTES = 1216;

const ENC_BYTES = 1120;
const TAG_BYTES = 16;
const INFO_PREFIX = '@le-space/handover:v2:';
const ENVELOPE_KEYS = ['ct', 'enc', 'kem', 'v'];
const BASE64URL = /^[A-Za-z0-9_-]*$/;
const encoder = new TextEncoder();

/** @type {CipherSuite | undefined} */
let suite;

/** Built on first use, so that importing this module does nothing. */
function cipherSuite() {
  suite ??= new CipherSuite({
    kem: new XWing(),
    kdf: new HkdfSha256(),
    aead: new Aes256Gcm(),
  });
  return suite;
}

/** @param {unknown} value @param {string} what @returns {Uint8Array} a copy */
function bytesOf(value, what) {
  if (value instanceof Uint8Array) return value.slice();
  if (value instanceof ArrayBuffer) return new Uint8Array(value.slice(0));
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(
      value.buffer,
      value.byteOffset,
      value.byteLength
    ).slice();
  }
  throw new TypeError(`${what} must be bytes`);
}

/** @param {unknown} value @param {string} what */
function assertText(value, what) {
  if (typeof value !== 'string' || value.length === 0) {
    throw new TypeError(`${what} must be a non-empty string`);
  }
}

/** @param {string} label */
const infoFor = (label) => encoder.encode(`${INFO_PREFIX}${label}`);

/** @param {string} slot */
const aadFor = (slot) => encoder.encode(slot);

/** @param {Uint8Array} bytes */
function toBase64Url(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary)
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

/**
 * Strict: only the canonical, unpadded encoding of some bytes decodes, so an
 * envelope has exactly one spelling.
 *
 * @param {unknown} value @param {string} what
 */
function fromBase64Url(value, what) {
  if (
    typeof value !== 'string' ||
    !BASE64URL.test(value) ||
    value.length % 4 === 1
  ) {
    throw malformed(`${what} is not base64url`);
  }
  const padded = value.replace(/-/g, '+').replace(/_/g, '/');
  const binary = atob(padded + '='.repeat((4 - (padded.length % 4)) % 4));
  const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
  if (toBase64Url(bytes) !== value) {
    throw malformed(`${what} is not canonical base64url`);
  }
  return bytes;
}

/** @param {string} message */
const malformed = (message) =>
  new VaultError(`The envelope is malformed: ${message}`, {
    code: ERROR_CODES.HANDOVER_MALFORMED,
  });

/**
 * @param {unknown} envelope
 * @returns {{ enc: Uint8Array, ct: Uint8Array }}
 */
function parseEnvelope(envelope) {
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) {
    throw malformed('not an object');
  }
  const record = /** @type {Record<string, unknown>} */ (envelope);
  if (record.v !== HANDOVER_VERSION || record.kem !== HANDOVER_KEM) {
    throw new VaultError(
      `Only envelopes { v: ${HANDOVER_VERSION}, kem: '${HANDOVER_KEM}' } are read here, ` +
        `not v: ${JSON.stringify(record.v)}, kem: ${JSON.stringify(record.kem)}`,
      { code: ERROR_CODES.HANDOVER_UNSUPPORTED }
    );
  }
  const keys = Object.keys(record).sort();
  if (
    keys.length !== ENVELOPE_KEYS.length ||
    keys.some((k, i) => k !== ENVELOPE_KEYS[i])
  ) {
    throw malformed(
      `it holds ${keys.join(', ')}; an envelope holds ${ENVELOPE_KEYS.join(', ')}`
    );
  }
  const enc = fromBase64Url(record.enc, 'enc');
  if (enc.length !== ENC_BYTES) {
    throw malformed(`enc is ${enc.length} bytes, not ${ENC_BYTES}`);
  }
  const ct = fromBase64Url(record.ct, 'ct');
  if (ct.length < TAG_BYTES) {
    throw malformed(`ct is ${ct.length} bytes, shorter than its tag`);
  }
  return { enc, ct };
}

/**
 * @param {unknown} ownKey
 * @returns {CryptoKey}
 */
function privateKeyOf(ownKey) {
  const key = /** @type {any} */ (ownKey)?.privateKey ?? ownKey;
  if (key?.type !== 'private' || key?.algorithm?.name !== 'X-Wing') {
    throw new TypeError(
      'ownKey must be what deriveAgreementKey returned, or its privateKey'
    );
  }
  return key;
}

/**
 * The agreement key a passkey gives for one purpose: a private key, and the
 * public half to publish where senders look for it.
 *
 * `info` names the purpose and carries a version, like every derivation from
 * the PRF output (`'<app>/<what>-agreement/v2'`). Changing it gives another
 * key, and nothing sealed to the old public key opens with the new one. Use an
 * `info` of its own here: never the one an X25519 key was derived under.
 *
 * Deterministic: the same PRF output and `info` give the same key, on every
 * device the passkey is used on. HPKE's `DeriveKeyPair` for X-Wing, over 32
 * bytes from `deriveSubkey(prfOutput, info)`.
 *
 * @param {Uint8Array} prfOutput - From `readPrfOutput`, at least 32 bytes.
 * @param {string} info - Domain separation, non-empty.
 * @returns {Promise<{ publicKey: Uint8Array, privateKey: CryptoKey }>}
 *   `publicKey` is 1216 bytes. `privateKey` is for `openSealed` only: an
 *   object holding the 32-byte X-Wing seed in JavaScript memory.
 */
export async function deriveAgreementKey(prfOutput, info) {
  const ikm = await deriveSubkey(prfOutput, info);
  try {
    const kem = cipherSuite().kem;
    // deriveSubkey returns a Uint8Array of its own, so this is the only copy.
    const pair = await kem.deriveKeyPair(ikm);
    const publicKey = new Uint8Array(
      await kem.serializePublicKey(pair.publicKey)
    ).slice();
    return { publicKey, privateKey: pair.privateKey };
  } finally {
    ikm.fill(0);
  }
}

/**
 * Seal bytes so that only the holder of one agreement key opens them, under
 * one label and in one slot.
 *
 * @param {Uint8Array} bytes - What to hand over, at least one byte.
 * @param {Uint8Array} recipientPublicKey - The reader's, 1216 bytes, as
 *   `deriveAgreementKey` gave it to them.
 * @param {{ label: string, slot: string }} where - `label` says what the
 *   bytes are for (`'<app>/list-key'`), `slot` where this copy lives (a list
 *   address and an epoch, say). Both must be given again to open it.
 * @returns {Promise<{ v: 2, kem: 'x-wing', enc: string, ct: string }>} Plain
 *   JSON; nothing in it is secret.
 * @throws {TypeError} on input that is not what is described above.
 * @throws {VaultError} `HANDOVER_KEY_INVALID` when the public key is refused
 *   (X-Wing checks the ML-KEM half before it encapsulates).
 */
export async function sealFor(
  bytes,
  recipientPublicKey,
  { label, slot } = /** @type {any} */ ({})
) {
  const plaintext = bytesOf(bytes, 'bytes');
  if (plaintext.length === 0) throw new TypeError('bytes must not be empty');
  const publicBytes = bytesOf(recipientPublicKey, 'recipientPublicKey');
  if (publicBytes.length !== AGREEMENT_PUBLIC_KEY_BYTES) {
    throw new TypeError(
      `recipientPublicKey must be ${AGREEMENT_PUBLIC_KEY_BYTES} bytes, not ${publicBytes.length}`
    );
  }
  assertText(label, 'label');
  assertText(slot, 'slot');

  const hpke = cipherSuite();
  try {
    const publicKey = await hpke.kem.deserializePublicKey(publicBytes.buffer);
    const sealed = await hpke.seal(
      { recipientPublicKey: publicKey, info: infoFor(label) },
      plaintext,
      aadFor(slot)
    );
    return {
      v: HANDOVER_VERSION,
      kem: HANDOVER_KEM,
      enc: toBase64Url(new Uint8Array(sealed.enc)),
      ct: toBase64Url(new Uint8Array(sealed.ct)),
    };
  } catch (cause) {
    throw new VaultError('Could not seal to this public key', {
      code: ERROR_CODES.HANDOVER_KEY_INVALID,
      cause,
    });
  } finally {
    plaintext.fill(0);
  }
}

/**
 * Open an envelope sealed for this agreement key, under the label and in the
 * slot it was sealed for.
 *
 * @param {{ v: 2, kem: 'x-wing', enc: string, ct: string }} envelope
 * @param {{ privateKey: CryptoKey } | CryptoKey} ownKey - What
 *   `deriveAgreementKey` returned, or its `privateKey`.
 * @param {{ label: string, slot: string }} where - As given to `sealFor`.
 * @returns {Promise<Uint8Array>} The bytes handed over.
 * @throws {TypeError} on a key or a label or slot that is not what is
 *   described above.
 * @throws {VaultError} `HANDOVER_UNSUPPORTED` for any other version or KEM
 *   (version 1 included), `HANDOVER_MALFORMED` for an envelope that is not
 *   one, `HANDOVER_LOCKED` when it does not open: sealed for another key,
 *   another label or another slot, or changed since.
 */
export async function openSealed(
  envelope,
  ownKey,
  { label, slot } = /** @type {any} */ ({})
) {
  const { enc, ct } = parseEnvelope(envelope);
  const recipientKey = privateKeyOf(ownKey);
  assertText(label, 'label');
  assertText(slot, 'slot');

  let opened;
  try {
    opened = await cipherSuite().open(
      { recipientKey, enc: enc.buffer, info: infoFor(label) },
      ct,
      aadFor(slot)
    );
  } catch (cause) {
    throw new VaultError(
      'The envelope does not open with this key, label and slot',
      { code: ERROR_CODES.HANDOVER_LOCKED, cause }
    );
  }
  return new Uint8Array(opened);
}
