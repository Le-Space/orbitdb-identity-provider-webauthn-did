import type * as VerificationUtils from './verification.d.ts';

export type WebAuthnAlgorithm = 'Ed25519' | 'P-256';
export type KeystoreEncryptionMethod = 'prf' | 'largeBlob' | 'hmac-secret';
export type AuthenticatorType = 'platform' | 'cross-platform' | 'any';

export const ERROR_CODES: Readonly<{
  WEBAUTHN_NOT_SUPPORTED: 'WEBAUTHN_NOT_SUPPORTED';
  WEBAUTHN_CREDENTIAL_CREATE_FAILED: 'WEBAUTHN_CREDENTIAL_CREATE_FAILED';
  WEBAUTHN_AUTHENTICATION_FAILED: 'WEBAUTHN_AUTHENTICATION_FAILED';
  WEBAUTHN_VERIFICATION_FAILED: 'WEBAUTHN_VERIFICATION_FAILED';
  KEYSTORE_ENCRYPTION_FAILED: 'KEYSTORE_ENCRYPTION_FAILED';
  VARSIG_VERIFICATION_FAILED: 'VARSIG_VERIFICATION_FAILED';
  INVALID_INPUT: 'INVALID_INPUT';
  VAULT_MALFORMED: 'VAULT_MALFORMED';
  VAULT_NO_SLOT: 'VAULT_NO_SLOT';
  VAULT_LOCKED: 'VAULT_LOCKED';
  VAULT_SLOT_EXISTS: 'VAULT_SLOT_EXISTS';
  VAULT_LAST_SLOT: 'VAULT_LAST_SLOT';
}>;

export const IDENTITY_TYPES: Readonly<{
  WEBAUTHN: 'webauthn';
  WEBAUTHN_VARSIG: 'webauthn-varsig';
}>;

export const KEY_TYPES: Readonly<{
  ED25519: 'Ed25519';
  P256: 'P-256';
  SECP256K1: 'secp256k1';
}>;

export const KEYSTORE_ENCRYPTION_METHODS: Readonly<{
  PRF: 'prf';
  LARGE_BLOB: 'largeBlob';
  HMAC_SECRET: 'hmac-secret';
}>;

export const STORAGE_KEYS: Readonly<{
  WEBAUTHN_CREDENTIAL: 'webauthn-credential';
  WEBAUTHN_CREDENTIAL_SAFE: 'webauthn_credential_info';
  WEBAUTHN_VARSIG_CREDENTIAL: 'webauthn-varsig-credential';
  WEBAUTHN_HARDWARE_SIGNER: 'webauthn_ed25519_hardware_signer';
}>;

export const WEBAUTHN_CLIENT_DATA_TYPES: Readonly<{
  GET: 'webauthn.get';
  CREATE: 'webauthn.create';
}>;

export const CRYPTO_ALGORITHMS: Readonly<{
  AES_GCM: 'AES-GCM';
  HKDF: 'HKDF';
  SHA_256: 'SHA-256';
  ED25519: 'Ed25519';
}>;

export const DID_KEY_PREFIX: 'did:key:';

export class WebAuthnIdentityError extends Error {
  code: string;
  cause?: unknown;
  constructor(message: string, options?: { code?: string; cause?: unknown });
}

export class WebAuthnNotSupportedError extends WebAuthnIdentityError {
  constructor(message?: string, options?: { code?: string; cause?: unknown });
}
export class WebAuthnCredentialError extends WebAuthnIdentityError {
  constructor(message: string, options?: { code?: string; cause?: unknown });
}
export class WebAuthnAuthenticationError extends WebAuthnIdentityError {
  constructor(message: string, options?: { code?: string; cause?: unknown });
}
export class WebAuthnVerificationError extends WebAuthnIdentityError {
  constructor(message: string, options?: { code?: string; cause?: unknown });
}
export class KeystoreEncryptionError extends WebAuthnIdentityError {
  constructor(message: string, options?: { code?: string; cause?: unknown });
}
export class VarsigVerificationError extends WebAuthnIdentityError {
  constructor(message: string, options?: { code?: string; cause?: unknown });
}
/** The authenticator answered without a PRF output; nothing stands in for it. */
export class PrfUnavailableError extends KeystoreEncryptionError {
  code: 'PRF_UNAVAILABLE';
  constructor(message?: string, options?: { cause?: unknown });
}
/** A vault refused; `code` says why. */
export class VaultError extends KeystoreEncryptionError {
  code: VaultErrorCode;
  constructor(
    message: string,
    options?: { code?: VaultErrorCode; cause?: unknown }
  );
}

export interface WebAuthnPublicKey {
  algorithm: number;
  keyType: number | string;
  curve: number | string;
  x: Uint8Array;
  y: Uint8Array;
}

export interface WebAuthnCredentialInfo {
  credentialId: string;
  rawCredentialId: Uint8Array;
  publicKey: WebAuthnPublicKey | Uint8Array;
  /**
   * Relying party id the credential is registered under. Returned by
   * `createCredential`; absent from credentials stored before it was.
   */
  rpId?: string;
  userId?: string;
  displayName?: string;
  /** Random 64-byte WebAuthn user handle, base64url. Not derived from userId. */
  userHandle?: string;
  attestationObject?: Uint8Array;
  prfInput?: Uint8Array;
  did?: string;
  algorithm?: WebAuthnAlgorithm;
  [key: string]: unknown;
}

export interface CreateCredentialOptions {
  /** Account label for the credential picker. Not an identifier. */
  userId?: string;
  displayName?: string;
  domain?: string;
  /**
   * The PRF input asked at registration and kept as `credential.prfInput`.
   * Default `prfInputForRelyingParty(domain)`. An application that shares its
   * relying party id with another one (WebAuthn related origins) passes its
   * own, so their PRF outputs are unrelated. Never a random one.
   */
  prfInput?: Uint8Array | ArrayBuffer;
  encryptKeystore?: boolean;
  keystoreEncryptionMethod?: KeystoreEncryptionMethod;
  discoverableCredentials?: boolean;
  /**
   * Which authenticators the browser offers: the device's own, a security key
   * or phone, or every kind. Default `'any'`: the request names none.
   */
  authenticatorType?: AuthenticatorType;
  /** The WebAuthn name for `authenticatorType`; the two must not disagree. */
  authenticatorAttachment?: AuthenticatorAttachment;
  /** Not read: a registration always requires user verification. */
  userVerification?: UserVerificationRequirement;
  [key: string]: unknown;
}

export interface WebAuthnConfig {
  discoverableCredentials?: boolean;
  /**
   * Whether identity proofs in the first format (before 0.14.0) verify, and
   * are kept in use by a device that has one stored. Unset: accepted, with
   * one console notice. `true`: accepted knowingly. `false`: refused — the
   * only setting under which a 32-byte signature by the same passkey cannot
   * be turned into an identity.
   */
  acceptLegacyProofs?: boolean | undefined;
  userVerification?: UserVerificationRequirement;
  /** Not read by `configureWebAuthn`; give `createCredential` an `authenticatorType`. */
  authenticatorAttachment?: AuthenticatorAttachment;
  residentKey?: ResidentKeyRequirement;
  requireResidentKey?: boolean;
  [key: string]: unknown;
}

export interface WebAuthnSupportStatus {
  supported: boolean;
  platformAuthenticator: boolean;
  error: string | null;
  message: string;
}

export interface LargeBlobPayload {
  type: string;
  version?: number;
  [key: string]: unknown;
}

export interface EncryptionResult {
  ciphertext: Uint8Array;
  iv: Uint8Array;
}

export interface WrappedSecretKey {
  wrappedSK: Uint8Array;
  wrappingIV: Uint8Array;
  salt: Uint8Array;
  prfSource?: string;
}

export interface EncryptedKeystoreData {
  ciphertext: Uint8Array;
  iv: Uint8Array;
  credentialId: string;
  publicKey?: WebAuthnPublicKey | Uint8Array;
  wrappedSK?: Uint8Array;
  wrappingIV?: Uint8Array;
  salt?: Uint8Array;
  encryptionMethod?: KeystoreEncryptionMethod;
  keyType?: string;
  timestamp?: number;
  [key: string]: unknown;
}

export interface ExtensionSupport {
  largeBlob: boolean;
  hmacSecret: boolean;
}

export class WebAuthnDIDProvider {
  credentialId: string;
  publicKey: WebAuthnPublicKey | Uint8Array;
  rawCredentialId: Uint8Array;
  type: 'webauthn';

  constructor(credentialInfo: WebAuthnCredentialInfo);
  static isSupported(): boolean;
  static isPlatformAuthenticatorAvailable(): Promise<boolean>;
  static createCredential(
    options?: CreateCredentialOptions
  ): Promise<WebAuthnCredentialInfo>;
  static extractPublicKey(
    credential: PublicKeyCredential
  ): Promise<WebAuthnPublicKey>;
  static createDID(credentialInfo: WebAuthnCredentialInfo): Promise<string>;
  static arrayBufferToBase64url(buffer: ArrayBuffer | ArrayBufferView): string;
  static base64urlToArrayBuffer(base64url: string): ArrayBuffer;
  /** A proof over `data`; `context` defaults to `'data'`. */
  sign(
    data: string | Uint8Array,
    options?: { context?: string }
  ): Promise<string>;
  /** Whether `signatureData` is a proof over `data` by `publicKey`, made in `context` (default `'data'`). */
  verify(
    signatureData: string,
    data: string | Uint8Array,
    publicKey: Uint8Array | { x: ArrayLike<number>; y: ArrayLike<number> },
    options?: { context?: string; acceptLegacyProofs?: boolean | undefined }
  ): Promise<boolean>;
}

/** What a proof from `WebAuthnDIDProvider.sign` is about. Identity bindings use `IDENTITY`. */
export const PROOF_CONTEXTS: Readonly<{ IDENTITY: 'identity'; DATA: 'data' }>;

/**
 * Which format a proof is in, by its challenge: `2` for the current one
 * (labelled, longer than a hash), `1` for the first (a bare 32-byte hash),
 * `null` for anything else. Verifies nothing.
 */
export function proofFormat(encodedProof: unknown): 1 | 2 | null;

export class OrbitDBWebAuthnIdentityProvider {
  constructor(options?: Record<string, unknown>);
  getId(options?: Record<string, unknown>): Promise<string>;
  signIdentity(
    data: string | Uint8Array,
    options?: Record<string, unknown>
  ): Promise<unknown>;
  static verifyIdentity(identity: unknown): Promise<boolean>;
}

export function OrbitDBWebAuthnIdentityProviderFunction(
  options?: Record<string, unknown>
): OrbitDBWebAuthnIdentityProvider;

export function registerWebAuthnProvider(): boolean;

export function checkWebAuthnSupport(): Promise<WebAuthnSupportStatus>;

export function configureWebAuthn(config: WebAuthnConfig): WebAuthnConfig;

export function getWebAuthnConfig(): WebAuthnConfig;

export function resetWebAuthnConfig(): WebAuthnConfig;

export function createDidLargeBlobPayload(
  credentialInfo: WebAuthnCredentialInfo
): LargeBlobPayload;

export function parseDidLargeBlobPayload(
  payload: unknown
): WebAuthnCredentialInfo;

export function createVarsigLargeBlobPayload(
  credentialInfo: WebAuthnCredentialInfo
): LargeBlobPayload;

export function parseVarsigLargeBlobPayload(
  payload: unknown
): WebAuthnCredentialInfo;

export function readLargeBlobMetadata(
  options?: Record<string, unknown>
): Promise<unknown>;

export function writeLargeBlobMetadata(
  credentialId: Uint8Array,
  payload: unknown,
  options?: Record<string, unknown>
): Promise<unknown>;

export function storeWebAuthnCredential(
  credential: WebAuthnCredentialInfo,
  key?: string
): void;

export function loadWebAuthnCredential(
  key?: string
): WebAuthnCredentialInfo | null;

export function clearWebAuthnCredential(key?: string): void;

export function storeWebAuthnCredentialSafe(
  credential: Record<string, unknown>,
  key?: string
): void;

export function loadWebAuthnCredentialSafe(
  key?: string
): Record<string, unknown> | null;

export function clearWebAuthnCredentialSafe(key?: string): void;

/**
 * The PRF output, or `{ seed: null }` without PRF. Without a `prfInput` it asks
 * a random question, so the seed never comes back (and says so on the
 * console): prefer `readPrfOutput`.
 */
export function extractPrfSeedFromCredential(
  credential: Record<string, unknown>,
  options?: {
    rpId?: string;
    prfInput?: Uint8Array;
    discoverableCredentials?: boolean;
  }
): Promise<
  { seed: Uint8Array; source: 'prf' } | { seed: null; source: 'none' }
>;

export function generateSecretKey(): Uint8Array;

export function encryptWithAESGCM(
  data: Uint8Array,
  sk: Uint8Array
): Promise<EncryptionResult>;

export function decryptWithAESGCM(
  ciphertext: Uint8Array,
  sk: Uint8Array,
  iv: Uint8Array
): Promise<Uint8Array>;

export function addLargeBlobToCredentialOptions<
  T extends Record<string, unknown>,
>(
  credentialOptions: T,
  sk: Uint8Array
): T & { extensions: Record<string, unknown> };

export function addPRFToCredentialOptions<T extends Record<string, unknown>>(
  credentialOptions: T,
  prfInput?: Uint8Array
): {
  credentialOptions: T & { extensions: Record<string, unknown> };
  prfInput: Uint8Array;
};

export function retrieveSKFromLargeBlob(
  credentialId: Uint8Array,
  rpId: string
): Promise<Uint8Array>;

export function addHmacSecretToCredentialOptions<
  T extends Record<string, unknown>,
>(credentialOptions: T): T & { extensions: Record<string, unknown> };

export function wrapSKWithHmacSecret(
  credentialId: Uint8Array,
  sk: Uint8Array,
  rpId: string
): Promise<WrappedSecretKey>;

export function wrapSKWithPRF(
  credentialId: Uint8Array,
  sk: Uint8Array,
  rpId: string,
  prfInput?: Uint8Array
): Promise<WrappedSecretKey>;

export function unwrapSKWithHmacSecret(
  credentialId: Uint8Array,
  wrappedSK: Uint8Array,
  wrappingIV: Uint8Array,
  salt: Uint8Array,
  rpId: string
): Promise<Uint8Array>;

export function unwrapSKWithPRF(
  credentialId: Uint8Array,
  wrappedSK: Uint8Array,
  wrappingIV: Uint8Array,
  salt: Uint8Array,
  rpId: string
): Promise<Uint8Array>;

export function storeEncryptedKeystore(
  data: EncryptedKeystoreData,
  credentialId: string
): Promise<void>;

export function loadEncryptedKeystore(
  credentialId: string
): Promise<EncryptedKeystoreData>;

export function clearEncryptedKeystore(credentialId: string): Promise<void>;

export function checkExtensionSupport(): Promise<ExtensionSupport>;

/** Options for `WebAuthnVarsigProvider.createCredential`. */
export interface VarsigCredentialOptions {
  /** Account label for the credential picker. Not an identifier. */
  userId?: string;
  displayName?: string;
  /** Relying party id. Default: the page's hostname. */
  domain?: string;
  discoverableCredentials?: boolean;
  /**
   * Which authenticators the browser offers: the device's own, a security key
   * or phone, or every kind. Default `'any'`: the request names none.
   */
  authenticatorType?: AuthenticatorType;
  /** The WebAuthn name for `authenticatorType`; the two must not disagree. */
  authenticatorAttachment?: AuthenticatorAttachment;
  /**
   * Not read: a registration always requires user verification, because a
   * varsig signature without the UV flag is refused.
   */
  userVerification?: UserVerificationRequirement;
  /** Offer only P-256 (ES256). */
  forceP256?: boolean;
  [key: string]: unknown;
}

/** What `WebAuthnVarsigProvider.createCredential` returns. */
export interface VarsigCredential {
  credentialId: Uint8Array;
  publicKey: Uint8Array;
  /** `did:key` of the public key. */
  did: string;
  algorithm: WebAuthnAlgorithm;
  /** COSE key type, algorithm and curve from the attestation. */
  cose: { kty: number; alg: number; crv: number };
  /** Relying party id the credential is registered under. */
  rpId: string;
  [key: string]: unknown;
}

/** How a varsig signature asks the authenticator: at construction or per call. */
export interface VarsigSignOptions {
  /** Default `'preferred'`. */
  userVerification?: UserVerificationRequirement;
  mediation?: CredentialMediationRequirement;
  discoverableCredentials?: boolean;
}

export class WebAuthnVarsigProvider {
  constructor(credential: Record<string, unknown>, options?: VarsigSignOptions);
  static isSupported(): boolean;
  static createCredential(
    options?: VarsigCredentialOptions
  ): Promise<VarsigCredential>;
  signPayload(
    payloadBytes: Uint8Array,
    domainLabel?: string,
    options?: VarsigSignOptions
  ): Promise<Uint8Array>;
  sign(
    data: string | Uint8Array,
    domainLabel?: string,
    options?: VarsigSignOptions
  ): Promise<Uint8Array>;
  verify(
    signature: Uint8Array,
    publicKey: Uint8Array,
    data: string | Uint8Array,
    domainLabel?: string
  ): Promise<boolean>;
}

export function createWebAuthnVarsigIdentity(
  options?: Record<string, unknown>
): Promise<unknown>;

/**
 * An `Identities`-compatible object for OrbitDB, built synchronously around
 * one varsig identity. `fallbackIdentities` verifies entries this cannot, as
 * from a worker signer.
 */
export function createWebAuthnVarsigIdentities(
  identity: unknown,
  domainLabels?: Record<string, string>,
  storage?: unknown,
  fallbackIdentities?: unknown
): unknown;

/** The identity's block: its hash (a CID string) and its bytes. */
export function encodeIdentityValue(
  value: unknown
): Promise<{ hash: string; bytes: Uint8Array }>;
export function decodeVarsigIdentityFromBytes(
  bytes: Uint8Array,
  domainLabels?: Record<string, string>
): Promise<unknown>;
export function verifyVarsigIdentity(
  identity: unknown,
  domainLabels?: Record<string, string>
): Promise<boolean>;
/** `get` and `put` on the instance's blockstore; `null` without one. */
export function createIpfsIdentityStorage(ipfs?: unknown): {
  /**
   * The block's bytes, from Helia 7's blockstore or an older one; `undefined`
   * when it is not found within 30 seconds.
   */
  get(hash: string): Promise<Uint8Array | undefined>;
  put(hash: string, bytes: Uint8Array): Promise<void>;
} | null;
/** OrbitDB's identities, made to verify varsig entries as well. */
export function wrapWithVarsigVerification(
  defaultIdentities: unknown,
  ipfs?: unknown,
  domainLabels?: Record<string, string>
): unknown;

export const DEFAULT_DOMAIN_LABELS: Record<string, string>;

export function storeWebAuthnVarsigCredential(
  credential: Record<string, unknown>,
  key?: string
): void;

export function loadWebAuthnVarsigCredential(
  key?: string
): Record<string, unknown> | null;

export function clearWebAuthnVarsigCredential(key?: string): void;

export function isUnsupportedVarsigEnvelopeError(error: unknown): boolean;

export interface VerificationResult {
  success: boolean;
  error?: string | null;
  timestamp: number;
  [key: string]: unknown;
}

export interface DataEntryVerificationOptions<TEntry = unknown> {
  matchFn?: (entryInDatabase: unknown, expectedEntry: TEntry) => boolean;
  checkLog?: boolean;
}

export function verifyDatabaseUpdate(
  database: unknown,
  identityHash: string,
  expectedWebAuthnDID: string
): Promise<VerificationResult>;

export function verifyIdentityStorage(
  identities: unknown,
  identity: { id: string; hash: string; [key: string]: unknown },
  timeoutMs?: number
): Promise<VerificationResult>;

export function verifyDataEntries<TEntry extends { id: string }>(
  database: unknown,
  dataEntries: TEntry[],
  expectedWebAuthnDID: string,
  options?: DataEntryVerificationOptions<TEntry>
): Promise<Map<string, VerificationResult>>;

export function isValidWebAuthnDID(did: string): boolean;

export function extractWebAuthnDIDSuffix(did: string): string | null;

export function compareWebAuthnDIDs(did1: string, did2: string): boolean;

export function createVerificationResult(
  success: boolean,
  details?: Record<string, unknown>
): VerificationResult;

export { VerificationUtils };

/**
 * Restoring on a device that has stored nothing (#61).
 */
export interface RestoredIdentity {
  did: string;
  publicKey: { x: Uint8Array; y: Uint8Array };
  /** The credential id as base64url text. Before 0.7.0 this was the bytes. */
  credentialId: string;
  /** The credential id as bytes. */
  rawCredentialId: Uint8Array;
  /** Derived from `prfOutput` with the DID mixed in. */
  signingKey: Uint8Array;
  /**
   * The PRF output the first touch returned, 32 bytes: the root secret every
   * key of this passkey is derived from, `signingKey` included. Derive what
   * else is needed with `deriveSubkey` or `deriveAesKey` (`./vault`), or hand
   * it to the provider as `prfOutput`, then drop the bytes. No further touch.
   */
  prfOutput: Uint8Array;
  prfInput: Uint8Array;
  /** Ready for `OrbitDBWebAuthnIdentityProviderFunction({ webauthnCredential })`. */
  credential: WebAuthnCredentialInfo;
}

export interface RestoreIdentityOptions {
  rpId?: string;
  /**
   * The PRF input of the first touch; default `prfInputForRelyingParty(rpId)`.
   * The same input the credential was registered with (see
   * `CreateCredentialOptions.prfInput`).
   */
  prfInput?: Uint8Array | ArrayBuffer;
  timeout?: number;
  signingKeyType?: string;
  onTouch?: (step: { touch: number; of: number }) => void;
}

export const PRF_INPUT_INFO: string;

export function prfInputForRelyingParty(rpId?: string): Promise<Uint8Array>;

export function recoverPublicKeyCandidates(
  assertion: unknown
): Promise<Array<{ x: bigint; y: bigint }>>;

export function recoverPublicKey(
  first: unknown,
  second: unknown
): Promise<{ x: Uint8Array; y: Uint8Array }>;

export function restoreIdentityFromAuthenticator(
  options?: RestoreIdentityOptions
): Promise<RestoredIdentity>;

export function deriveSigningKeyBytes(
  seed: Uint8Array,
  did: string,
  keyType?: string
): Promise<Uint8Array>;

export function getPrfOutput(
  credential: Record<string, unknown>,
  options?: { rpId?: string }
): Promise<Uint8Array | null>;

/**
 * One read of the passkey's PRF output, and the keys derived from it. Read it
 * once and derive everything from that answer: each read is a touch.
 */
export function readPrfOutput(
  credential: {
    rawCredentialId: Uint8Array | ArrayBuffer | number[];
    /** The input the credential was registered with, if it has its own. */
    prfInput?: Uint8Array;
    [key: string]: unknown;
  },
  options?: {
    /** Defaults to this page's hostname. */
    rpId?: string;
    /** Overrides the credential's input. Never a random one: see the docs. */
    prfInput?: Uint8Array;
  }
): Promise<Uint8Array>;

/** HKDF-SHA-256, empty salt. `info` is part of the data format: version it. */
export function deriveSubkey(
  prfOutput: Uint8Array,
  info: string,
  options?: { /** 1 to 8160 bytes; default 32. */ length?: number }
): Promise<Uint8Array>;

/** A non-extractable AES-GCM-256 key whose material is `deriveSubkey(prfOutput, info)`. */
export function deriveAesKey(
  prfOutput: Uint8Array,
  info: string
): Promise<CryptoKey>;

/**
 * A secret several authenticators can open: a random vault key seals the
 * payload, and each authenticator has a slot holding that key. Plain JSON,
 * nothing secret in the clear.
 */
export interface Vault {
  /** 1 for a vault made fresh; 2 for one that replaces another, with `generation`. */
  version: 1 | 2;
  algorithm: 'AES-GCM';
  /** 16 random bytes, hex. */
  id: string;
  /**
   * Version 2 only: how many vaults this one has replaced, at least 1. Bound
   * into every ciphertext, so each slot vouches for it.
   */
  generation?: number;
  payload: { iv: string; ciphertext: string };
  slots: Array<{
    /** SHA-256 of the authenticator's raw credential id, hex. */
    kid: string;
    iv: string;
    ciphertext: string;
  }>;
}

/** One authenticator's way into a vault. */
export interface VaultSlotKey {
  /** `deriveAesKey(prfOutput, '<app>/vault-slot/v1')`, or 32 raw bytes. */
  slotKey: CryptoKey | Uint8Array;
  rawCredentialId: Uint8Array;
}

/** A new vault with one slot, for the authenticator that creates it. */
export function createVault(
  payload: Uint8Array,
  firstSlot: VaultSlotKey,
  /** `generation`: for a vault that replaces another, `generationOf(replaced) + 1`. */
  options?: { generation?: number }
): Promise<{ vault: Vault; vaultKey: Uint8Array }>;

/**
 * How many vaults this one has replaced: 0 for a vault made fresh. Of two
 * records an authenticator's slot opens, the higher generation is the later.
 * Read from the record — only opening it shows the number is genuine.
 */
export function generationOf(vault: Vault): number;

/** Throws `VaultError`: `VAULT_NO_SLOT`, `VAULT_LOCKED`, `VAULT_MALFORMED`. */
export function openVault(
  vault: Vault,
  slot: VaultSlotKey
): Promise<{ payload: Uint8Array; vaultKey: Uint8Array }>;

/** A new record with one more slot. Throws `VAULT_SLOT_EXISTS`, `VAULT_LOCKED`. */
export function addSlot(
  vault: Vault,
  vaultKey: Uint8Array,
  slot: VaultSlotKey
): Promise<Vault>;

/**
 * A new record without that authenticator's slot. Revokes nothing already
 * opened. Throws `VAULT_NO_SLOT`, `VAULT_LAST_SLOT`.
 */
export function removeSlot(
  vault: Vault,
  rawCredentialId: Uint8Array
): Promise<Vault>;

/** A new record with a new payload, same key, same slots. Throws `VAULT_LOCKED`. */
export function replacePayload(
  vault: Vault,
  vaultKey: Uint8Array,
  payload: Uint8Array
): Promise<Vault>;

/** The slot id an authenticator is filed under. */
export function slotIdFor(rawCredentialId: Uint8Array): Promise<string>;

/** Where the vaults are kept, and what every unlock does with them. */
export {
  createVaultKeeper,
  rootPayload,
  rootOf,
  VaultKeeper,
  VaultRecord,
  VaultSlotInfo,
  OpenedVault,
  VaultPasskey,
} from './standalone';

/**
 * An Ed25519 signer derived from a secret — an identity that is nobody's
 * passkey, e.g. the books every key of their owner writes as. Same secret and
 * `info`, same DID everywhere. Use with `createSessionKeystore({ signer })`
 * and the provider's `signer` option.
 */
export function createSecretSigner(
  secret: Uint8Array,
  options: { info: string }
): Promise<{
  did: string;
  type: 'Ed25519';
  publicKey: Uint8Array;
  sign(data: Uint8Array): Promise<Uint8Array>;
}>;

export type VaultErrorCode =
  | 'VAULT_MALFORMED'
  | 'VAULT_NO_SLOT'
  | 'VAULT_LOCKED'
  | 'VAULT_SLOT_EXISTS'
  | 'VAULT_LAST_SLOT'
  | 'VAULT_STORE_UNREADABLE'
  | 'VAULT_SLOT_REMOVED'
  | 'VAULT_SLOT_IN_USE'
  | 'VAULT_SUPERSEDED'
  | 'HANDOVER_MALFORMED'
  | 'HANDOVER_UNSUPPORTED'
  | 'HANDOVER_LOCKED'
  | 'HANDOVER_KEY_INVALID';

declare const defaultExport: {
  WebAuthnDIDProvider: typeof WebAuthnDIDProvider;
  OrbitDBWebAuthnIdentityProvider: typeof OrbitDBWebAuthnIdentityProvider;
  OrbitDBWebAuthnIdentityProviderFunction: typeof OrbitDBWebAuthnIdentityProviderFunction;
  registerWebAuthnProvider: typeof registerWebAuthnProvider;
  checkWebAuthnSupport: typeof checkWebAuthnSupport;
  storeWebAuthnCredential: typeof storeWebAuthnCredential;
  storeWebAuthnCredentialSafe: typeof storeWebAuthnCredentialSafe;
  loadWebAuthnCredentialSafe: typeof loadWebAuthnCredentialSafe;
  clearWebAuthnCredentialSafe: typeof clearWebAuthnCredentialSafe;
  extractPrfSeedFromCredential: typeof extractPrfSeedFromCredential;
  loadWebAuthnCredential: typeof loadWebAuthnCredential;
  clearWebAuthnCredential: typeof clearWebAuthnCredential;
  VerificationUtils: typeof VerificationUtils;
};

export default defaultExport;

/**
 * OrbitDB's verified-identity cache is keyed by `signatures.id`, which this
 * provider keeps the same in every session of a passkey while the WebAuthn
 * proof changes; another session of the same passkey is then refused
 * (orbitdb/orbitdb#1258). Wraps an `Identities` instance so that such an
 * identity is checked again the way an uncached one would be.
 */
export function withoutStaleIdentityCache<
  T extends {
    verifyIdentity: (identity: unknown) => Promise<boolean>;
    verify: (
      signature: string,
      publicKey: string,
      data: string
    ) => Promise<boolean>;
  },
>(identities: T): T;

/** `Identities(options)` from `@orbitdb/core`, already wrapped by `withoutStaleIdentityCache`. */
export function createIdentities(
  options?: Record<string, unknown>
): Promise<unknown>;

export * from './passkey-steps';
