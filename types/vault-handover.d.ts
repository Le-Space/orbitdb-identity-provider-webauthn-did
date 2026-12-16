/**
 * `@le-space/orbitdb-identity-provider-webauthn-did/vault/handover`: handing a
 * secret to another person or device, sealed with HPKE (RFC 9180) and X-Wing,
 * a hybrid of ML-KEM-768 and X25519 (#113).
 */
export { VaultError, VaultErrorCode } from './standalone';

/** The envelope version written and read here. */
export const HANDOVER_VERSION: 2;
/** The KEM an envelope names. */
export const HANDOVER_KEM: 'x-wing';
/** Bytes in an agreement key's public half. */
export const AGREEMENT_PUBLIC_KEY_BYTES: 1216;

/** A key for opening envelopes, and the public half senders seal to. */
export interface AgreementKey {
  /** 1216 bytes: publish it where senders look for it. */
  publicKey: Uint8Array;
  /** For `openSealed` only. Holds the 32-byte X-Wing seed in JavaScript memory. */
  privateKey: CryptoKey;
}

/** Plain JSON; nothing in it is secret. */
export interface HandoverEnvelope {
  v: 2;
  kem: 'x-wing';
  /** X-Wing's ciphertext, 1120 bytes, unpadded base64url. */
  enc: string;
  /** The AEAD ciphertext with its tag, unpadded base64url. */
  ct: string;
}

/** What the bytes are for, and where this copy lives. Both are needed to open it. */
export interface HandoverPlace {
  label: string;
  slot: string;
}

/**
 * The agreement key a passkey gives for one purpose. Deterministic for a PRF
 * output and an `info`; use an `info` of its own (`'<app>/<what>-agreement/v2'`).
 */
export function deriveAgreementKey(
  prfOutput: Uint8Array,
  info: string
): Promise<AgreementKey>;

/** Seal bytes for the holder of one agreement key, under a label, in a slot. */
export function sealFor(
  bytes: Uint8Array,
  recipientPublicKey: Uint8Array,
  where: HandoverPlace
): Promise<HandoverEnvelope>;

/**
 * Open an envelope sealed for this key, under its label, in its slot.
 * Throws a `VaultError`: `HANDOVER_UNSUPPORTED`, `HANDOVER_MALFORMED` or
 * `HANDOVER_LOCKED`.
 */
export function openSealed(
  envelope: HandoverEnvelope,
  ownKey: AgreementKey | CryptoKey,
  where: HandoverPlace
): Promise<Uint8Array>;
