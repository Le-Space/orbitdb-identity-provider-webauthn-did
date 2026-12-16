/**
 * Handing a secret to another person or device: HPKE with X-Wing, hybrid of
 * ML-KEM-768 and X25519 (#113). See `src/keystore/handover.js`.
 *
 * An entry of its own, apart from `./vault`: this is the one place the vault
 * needs packages (`@hpke/core`, `@hpke/hybridkem-x-wing`), and an application
 * that only keeps a vault does not load them (`tests/vault-entry.test.js`
 * holds both entries to that).
 */
export {
  deriveAgreementKey,
  sealFor,
  openSealed,
  HANDOVER_VERSION,
  HANDOVER_KEM,
  AGREEMENT_PUBLIC_KEY_BYTES,
} from '../keystore/handover.js';
export { VaultError } from '../errors.js';
