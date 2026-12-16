# Changes

## 0.16.0

A key handed to another person or device can be sealed so that a quantum computer does not open it
later (#113). And this repository's production audit passes again.

### Added

- **`./vault/handover`: `deriveAgreementKey`, `sealFor`, `openSealed`** (#113). HPKE (RFC 9180),
  base mode, with X-Wing (ML-KEM-768 + X25519, draft-connolly-cfrg-xwing-kem) as its KEM,
  HKDF-SHA256 and AES-256-GCM. The reader derives an agreement key from the PRF output and
  publishes its 1216-byte public half; a sender seals bytes to it under a `label` (HPKE `info`) and
  a `slot` (associated data); the envelope `{ v: 2, kem: 'x-wing', enc, ct }` opens only for that
  reader, label and slot. Any other version, version 1 (X25519) included, is refused. New error
  codes `HANDOVER_MALFORMED`, `HANDOVER_UNSUPPORTED`, `HANDOVER_LOCKED`, `HANDOVER_KEY_INVALID`.

  An entry of its own, because it needs packages: `@hpke/core` 1.10.1 and `@hpke/hybridkem-x-wing`
  0.7.1, pinned exactly (with them `@hpke/common` and `mlkem`). `./vault` still imports no package,
  and neither the main nor the standalone entry loads the hand-over. X-Wing passes the draft's
  published test vectors. The private key is in JavaScript memory while it is used; see
  `SECURITY.md`.

### Repository

- **The production audit passes again.** GHSA-rfgr-cjwv-66j6 (CVE-2026-137201, moderate),
  published on 2026-12-15, is a regular expression denial of service in `semver`'s range parsing
  from 7.0.0 up to 7.8.5. It sits on `iso-web > iso-kv > conf > semver`, where the lockfile had
  7.7.3. The scoped override `conf>semver` (`^7.8.6`, inside the `^7.7.2` that conf 15 asks for)
  moves it to 7.8.6; no other package moves. It steers this repository's own install; an
  application resolves `semver` for itself, and conf's range already admits the fixed version.

## 0.15.0

An application that shares its relying party with another one – through WebAuthn related origins –
keeps a PRF input, and with it a root secret, of its own.

### Added

- **`createCredential()` and `restoreIdentityFromAuthenticator()` take a `prfInput` of their own,
  apart from the relying party id** (#110). Both derived the PRF input from the rpId
  (`prfInputForRelyingParty`); `readPrfOutput()` already took one. Two applications that share a
  relying party id – one listed in the other's `/.well-known/webauthn`, WebAuthn related origins –
  would ask the same passkey the same question, get the same answer, and derive their keys from one
  root secret. Each now passes its own, e.g. `prfInputForRelyingParty('<its own host>')`: the
  credential keeps it as `prfInput` (so `readPrfOutput` and the identity provider ask with it), and
  a restore asks its first touch with it and returns it. Without the option every request is what
  it was. An empty input, or anything but a `Uint8Array` or `ArrayBuffer`, is refused with a
  `TypeError` before any prompt.

  It separates applications that each ask with their own input. It does not stop code on a related
  origin from asking with another application's input: a browser binds the PRF input to no origin,
  so every origin listed for a relying party is trusted with that relying party's passkeys.

## 0.14.1

One identity, built from what a victim publishes, no longer locks the victim out of every database a
peer reads — for applications that verify through `createIdentities` or `withoutStaleIdentityCache`.
And the provider asks for @orbitdb/core 4.0.2.

### Security

- **`withoutStaleIdentityCache` checks the id signature itself instead of asking OrbitDB's signature
  cache.** @orbitdb/core up to 4.0.1 keeps one `verifyMessage` cache for the whole process, keyed by
  the signature alone; on a hit it answers whether the public key is the one it stored. An ECDSA
  signature over secp256k1 verifies under two public keys — the signer's and a second one
  recoverable from the signature. So anyone who has seen a victim's identity document could build an
  identity with the victim's `signatures.id` and that second key. It is refused by the binding check,
  but OrbitDB verifies the id signature first and caches it under the wrong key; from then on every
  identity of the victim is refused on that peer — through this wrapper too, which asked the same
  cache — until the page reloads. One entry referencing the crafted identity was enough, and it could
  be sent again after every reload. The wrapper now verifies `signatures.id` with `@libp2p/crypto`
  directly, so the victim's identity is checked on its own merits whatever the cache holds.
  secp256k1 signing keys are affected (the default); Ed25519 signatures cannot be recovered to a
  second key.

  Tested in `tests/stale-identity-cache.test.js`: an identity built from the victim's DID, id
  signature and recovered second key is refused, after which the wrapper still accepts the victim;
  and on an OrbitDB that answers every id signature with no, the wrapper still verifies the victim
  without asking it. Against the previous wrapper that test fails.

### Changed

- **`@orbitdb/core` `^4.0.2`** as the peer dependency (and in development). 4.0.2 keys its signature
  cache by public key and signature, keys its verified-identity cache by the identity's hash
  (orbitdb/orbitdb#1258), and checks in `Entry.verify` that an entry is signed with the key of the
  identity it names. Applications that build `Identities` themselves need 4.0.2 for the first two;
  with it, `withoutStaleIdentityCache` is redundant but harmless. 4.0.2 needs Node 22 or later where
  it runs in Node.

### Added

- **`restoreIdentityFromAuthenticator()` returns the PRF output it read, as `prfOutput`.** Its first
  touch asks the passkey for the PRF output, and the signing key is derived from it; the output
  itself was then thrown away. An application that derives keys of its own from the same output
  (with `deriveSubkey` or `deriveAesKey` from `./vault`) had to ask the passkey a third time after a
  restore, for an answer the restore already had. Now it takes `restored.prfOutput` (a `Uint8Array`,
  32 bytes), derives what it needs with the same `info` it used on the device that registered, and
  drops the bytes: they are the root secret every key of this passkey comes from. Handed to the
  provider as `prfOutput`, the same bytes also spare the provider's own PRF read. The authenticator
  is asked nothing new: the restore still makes the same two assertions, and `signingKey` is still
  `deriveSigningKeyBytes(prfOutput, did, signingKeyType)`.

## 0.14.0

An identity proof is a proof and nothing else: its challenge is labelled, and no longer something a
signature made for another protocol can stand in for.

A vault that replaces another says so, and a keeper never steps back to the one from before.

### Breaking

- **New identity proofs are in a new format, which 0.12.x and earlier cannot verify.** Update every
  peer that verifies identities — relays included — before any device creates a new identity proof
  on 0.14.0. A device that already has a proof stored keeps using it, so nothing changes for it until
  the application refuses the first format (below).

### Security

- **One 32-byte signature by the passkey could be turned into an identity for its DID.** The proof in
  `signatures.publicKey` is a WebAuthn assertion, and its challenge was `SHA-256(credentialId ‖ data)`
  — 32 bytes, a bare hash. The same passkey may sign for other protocols: since 0.8.0 it is meant to
  be a wallet key, and `signP256Challenge` signs any 32 bytes it is given. So a signature over a value
  somebody chose was, byte for byte, an identity proof for whatever that value hashed. An application
  that let the passkey sign one attacker-supplied "hash" handed out a permanent binding of the
  attacker's key to the victim's DID — proofs do not expire. Nothing this package ships signs chosen
  values (`@le-space/passkey-wallet` signs keccak hashes only), which is why this is a hazard for
  applications rather than a hole in them all. Found in an audit of 0.12.2.

  A label inside the hash would not have helped, since whoever picks the 32 bytes can hash the label
  in. The challenge itself is now
  `"orbitdb-webauthn-did:v2:<context>:" ‖ SHA-256(len(credentialId) ‖ credentialId ‖ data)`: longer
  than any hash and starting with text, so nothing that signs a 32-byte challenge can produce it, and
  a proof cannot pass for a wallet signature either. The context keeps an identity binding
  (`identity`) apart from what `WebAuthnDIDProvider.sign(data)` makes for an application (`data`): a
  proof over text an application was handed is not an identity. The credential id, which the proof
  names and the verifier cannot check, is length-prefixed. A proof in this format must also show the
  user was verified, not merely present — `sign()` always asked for it, and nothing checked.

- **The first format still verifies unless the application refuses it**, because every identity made
  before, and everything those identities wrote, is in it. While it does, the hole is open on the
  verifying side — an attacker forges a first-format proof whatever format the victim uses.
  `configureWebAuthn({ acceptLegacyProofs: false })` refuses it; a device with such a proof stored
  then makes a new one (one passkey prompt, a new identity document, the same DID), and entries
  written under the old document no longer verify on a peer that syncs them afresh. Unset, a
  first-format proof is accepted with one console notice; `true` accepts without it. An application
  with no history to keep should refuse from the start. See the README, "Identity proofs, and the
  first format".

- **A vault from before a renewal was taken as readily as the renewal.** `renew` is the answer to a
  stolen authenticator: a new vault key, a new vault, no slot for the key that went. The old record
  still exists wherever it was copied to, still opens for the authenticators that stayed, and still
  carries the stolen one's slot. A keeper took whatever `find` gave it and — once it kept a vault —
  never asked again, so a device shown the old record sealed everything that followed under a vault
  key the stolen authenticator knows, and a device that had adopted it stayed there for good. Found
  in an audit of 0.12.2.

  A renewed vault now carries a **generation**, one more than the vault it replaces, sealed into
  every slot (vault format version 2). A slot is sealed under a key only its authenticator derives,
  so each one that stays vouches for the number, and a removed authenticator — which knows the old
  vault key and nothing more — cannot pass an old vault off as newer. The keeper asks `find` on every
  unlock, takes one record or several, and of everything this authenticator's slot opens keeps the
  latest: a renewal made elsewhere is picked up as soon as it is shown, and nothing older than the
  vault kept here is ever taken. A record with this authenticator's slot that cannot be read — cut
  short, altered, or of a later format — is refused (`VAULT_MALFORMED`) on a device with nothing
  kept, as before, rather than passed over: a new vault made in its place would part the device from
  the real one for good.

  **What this cannot do:** a device with nothing kept, shown _only_ the old record, still opens it —
  no record says it was replaced. Put the renewed record wherever `find` reads from at once, and
  where the generation is known from something trusted, pass `open({ minGeneration })`: anything
  earlier is refused (`VAULT_SUPERSEDED`), neither kept nor replaced by a new vault.

  A vault made fresh is unchanged — version 1, generation 0, byte for byte what 0.12.x wrote and
  reads. A _renewed_ vault is version 2, which 0.12.x refuses as malformed: update every device
  before renewing.

### Fixed

- **A cancel at the keystore step no longer makes the identity without it.** With
  `encryptKeystore`, `createIdentity` caught every failure to create or unlock the encrypted
  keystore, logged it and went on, and the two wrapped what they caught in an error of their own. So
  a person who pressed Cancel on the step announced since 0.13.0 got an identity whose keystore key
  is not sealed, or, with `useKeystoreDID`, the same prompt again and then a plain `Error`.
  `PasskeyStepCancelled` now passes through all of them unchanged, as 0.13.0 promised.

### Added

- `generationOf(vault)` and `createVault(payload, slot, { generation })` in the main entry,
  `./standalone` and `./vault`; `open({ find, minGeneration })` on the vault keeper, where `find` may
  return several records, and `generation` and `findError` on what it returns; the `VaultError` code
  `VAULT_SUPERSEDED`.
- `configureWebAuthn({ acceptLegacyProofs })`; `sign(data, { context })` and
  `verify(proof, data, publicKey, { context, acceptLegacyProofs })` on `WebAuthnDIDProvider`;
  `PROOF_CONTEXTS` and `proofFormat(proof)` (`1`, `2` or `null`, by the challenge) in the main entry.

Tested in `tests/identity-proof-context.test.js`: the attack itself — a wallet signature over a
chosen 32 bytes verifies as an identity for the victim's DID in the first format, and no longer once
it is refused; the wallet signer refuses a current-format challenge; a proof made for an application
is not an identity; a touch without verification is not enough; and a device keeps a stored
first-format proof while it is accepted and replaces it once it is refused.

And in `tests/vault-generation.test.js`: the generation is sealed into slot and payload, and a
removed authenticator relabelling the old vault as newer gets a record that does not open; shown the
old and the renewed record in either order a device opens the renewed one; a device on the old vault
moves forward when shown the renewal, and one on the renewal is not moved back; `minGeneration`
refuses the old vault before it is kept; a record that cannot be read makes no vault of its own —
and, stated as a test, the limit above. The cancel at the keystore step is in
`tests/passkey-steps.test.js`, through `createIdentity` with and without `useKeystoreDID`.

## 0.13.0

An application can now say, before each passkey prompt, what it is for — and `./elements` brings a
dialog that does it.

### Added

- **Before each passkey prompt, a word on what it is for.** Creating a passkey-backed identity asks
  the authenticator three times in a row, and restoring one does too. Without a word in between
  that looks like a loop, and people cancel it. Le-Space/belege put a dialog between its prompts
  (#429), but only this package knows when it is about to ask and why. Every WebAuthn call here now
  first awaits `beforePasskeyCeremony(purpose)`. An application registers a handler with
  `setPasskeyStepHandler` and numbers an action's prompts with `withPasskeySteps(of, run)`. Every
  prompt after the first is then announced, with its purpose, and starts from the click that
  answers it. A cancel (`PasskeyStepCancelled`) stops before the authenticator is asked and reaches
  the caller unchanged, also through `sign()` and the signing key's PRF read, which turn other
  failures into errors or fallbacks of their own. Without a handler, or outside a plan, nothing
  changes. Exported from the root and from `./standalone`.
- **`./elements` with `<passkey-step-dialog>`:** that handler without a framework, after belege's
  `PasskeyStepDialog.svelte`. It shows "Passkey prompt n of m", a title and a reason per purpose,
  and **Continue** / **Cancel**. Its wording is in English and German and can be replaced per
  language; its colours come from custom properties. `connectPasskeyStepDialog(element)` makes it
  the handler. Le-Space/simple-todo's escrow01 is the first application to use it.

Tested in `tests/passkey-steps.test.js` (Node, through `createCredential`, the signing key's PRF
read, `sign()` and the restore against the mock authenticator) and
`tests/passkey-step-dialog.test.js` (Chromium, with its own `playwright.elements.config.js`, run in
CI once the browsers are installed).

### Repository

- **No `@libp2p/crypto` below 5.1.22 in this repository's own install** (#102). Up to 5.1.21 it is
  affected by GHSA-rvfr-cqwq-rc4j: its ASN.1 DER decoder can be driven into a long synchronous
  loop by a remote peer before authentication. The override applies to this repository's lockfile
  only. The package's own range, `^5.1.20`, already admits 5.1.22, so an application resolving it
  fresh gets the fixed version; one with an older lockfile should update it.

## 0.12.2

A request that names a passkey asks that passkey. Until now this entry stood under 0.12.1, but
0.12.1 was tagged before it merged and does not have it.

### Fixed

- **A PRF output came from whichever passkey answered.** With discoverable credentials on (the
  default), `buildCredentialRequestOptions` dropped the credential id it was given, so the browser
  let any passkey of the relying party answer: two passkeys of one site in one keychain, or two
  security keys plugged in. Every request that names a credential now carries it in
  `allowCredentials`; discoverable credentials decide only what a request without one does.
  `readPrfOutput` also checks which credential answered and refuses another one
  (`WebAuthnAuthenticationError`), and the provider's own read for the signing key derives nothing
  from it. Found in simple-todo's invoice01: a second passkey's vault slot was sealed under the
  first one's PRF output, and the second passkey could not open it. Le-Space/belege has asked with
  `discoverableCredentials: false` since its #429 for this reason. simple-todo's archived01 asked
  through `readPrfOutput` without it, and is fixed by updating to 0.12.2.
- **`extractPrfSeedFromCredential` named the credential all along, by accident.** From 0.2.8 on it
  passes `discoverableCredentials` on from its own options, and a key that is there but `undefined`
  counted as off; only a caller passing `true` was affected. It still does not check which
  credential answered: `readPrfOutput` does. Le-Space/invoice reads through it, so its requests
  named the passkey; it took any answer, and now reads through `readPrfOutput`
  (Le-Space/invoice#64). This entry first counted Le-Space/invoice among the applications that
  asked without a credential.

Tested in `tests/prf-keys.test.js` with discoverable credentials on: a request names the credential
it asks, and another credential's answer is refused.

## 0.12.1

A peer loads another peer's varsig identity from IPFS again, with Helia 7.

### Fixed

- **`createIpfsIdentityStorage(ipfs).get` returns the block's bytes.** It returned whatever
  `blockstore.get` gave, and Helia 7's blockstore (interface-blockstore 7) gives a generator of
  chunks. Both callers decoded that as bytes, `getIdentity` in `createWebAuthnVarsigIdentities` and
  the IPFS fallback in `wrapWithVarsigVerification`. The decode threw, their catch swallowed it, and
  a peer that had not cached a varsig identity never loaded it from IPFS. `get` now joins the
  chunks, still takes a blockstore that resolves to bytes, and waits at most 30 seconds for a block
  the node does not have, as OrbitDB's own block storage does. The declaration says
  `Promise<Uint8Array | undefined>` again.

Tested with two Helia 7 peers over libp2p and bitswap: the one without the identity loads it from
the other and verifies it, through either caller.

## 0.12.0

The vault's keeper, once for every application, and the vault on its own entry.

### Added

- **`createVaultKeeper({ storage, key, slotInfo })`** (main entry, `./standalone` and `./vault`):
  where an application keeps its vaults — anything with `getItem` and `setItem` — and what every
  unlock does with them. `open` opens the vault this authenticator has a slot in, else one `find`
  returns from elsewhere (a backup, an index), else makes one holding `create()`; `addPasskey`,
  `removePasskey` (by slot id, so a key not at hand can go), `renew` (new vault key and id, every key
  that stays answers and is checked against its slot, so none is left out by mistake),
  `replacePayload`, `status`, `records`. A key removed here is refused (`VAULT_SLOT_REMOVED`)
  instead of being given new, empty books; one key opens one vault per store; an unreadable store
  is refused (`VAULT_STORE_UNREADABLE`) and never overwritten. Le-Space/belege and Le-Space/invoice
  each built this around the vault for themselves; the store's format is Belege's (#406 there), and
  a record Belege's own code wrote opens unchanged.
- **`rootPayload(root)`** and **`rootOf(payload)`**: one 32-byte root as vault payload,
  `{"version":1,"root":"<hex>"}`, every other key derived from it with `deriveSubkey` — the bytes
  Belege's vaults hold.
- **The `./vault` entry**: `readPrfOutput`, `deriveSubkey`, `deriveAesKey`, the vault functions,
  the keeper, `rootPayload`, `rootOf`, `PrfUnavailableError` and `VaultError`, with no package in
  its import graph (`tests/vault-entry.test.js`). For applications without OrbitDB (#93, its first
  step).
- `VaultError` codes `VAULT_STORE_UNREADABLE`, `VAULT_SLOT_REMOVED` and `VAULT_SLOT_IN_USE`.

### Fixed

- **The production audit passes again.** Four `fast-uri` advisories published after 0.11.0
  (GHSA-w74x-v6f9-j3xg and GHSA-wjr9-j795-jxcr moderate, GHSA-xhq7-xmqj-769h and
  GHSA-333x-w4r6-6crp low) affect `fast-uri` below 3.1.9 on `iso-web > iso-kv > conf > ajv`. The
  override `ajv>fast-uri` goes from `^3.1.8` to `^3.1.9`, still on the 3 line ajv 8 asks for. It
  steers this repository's own install; an application resolves `fast-uri` for itself.
- **Declarations that said what the code does not.** Behaviour is unchanged.
  - `WebAuthnVarsigProvider` had no `static createCredential`, though `docs/API.md` calls it, no
    `isSupported` or `signPayload`, and no options for the constructor or `sign` (#95).
  - `createWebAuthnEd25519Credential` was declared, and documented, to resolve to `null` when the
    registration fails. It has always rejected, and now says so (#95).
  - The varsig identity helpers: `encodeIdentityValue` resolves to `{ hash, bytes }` and was
    declared to return bytes; `createWebAuthnVarsigIdentities` is synchronous and takes
    `(identity, domainLabels?, storage?, fallbackIdentities?)`; `wrapWithVarsigVerification` takes
    `(defaultIdentities, ipfs?, domainLabels?)`; `decodeVarsigIdentityFromBytes` and
    `verifyVarsigIdentity` take `domainLabels`; `createIpfsIdentityStorage` takes the IPFS
    instance, which the declared `Record<string, unknown>` refused for a typed Helia.
- The README and `docs/API.md` dated the varsig registration's authenticator fix to 0.9.1. It
  shipped in 0.10.0 (#95).

## 0.11.0

Another session of the same passkey may still write: OrbitDB's verified-identity cache, worked
around in the provider so that no application carries a copy.

### Added

- **`withoutStaleIdentityCache(identities)`** and **`createIdentities(options)`** (main entry and
  `./keystore`): `@orbitdb/core` 4 caches a verified identity under `signatures.id` and, on a hit,
  compares the whole identity. This provider keeps the id signature the same in every session of a
  passkey (the PRF-derived signing key) while the WebAuthn proof in `signatures.publicKey` is new per
  session — so whichever session's entries are verified first owns the cache, and every other
  session of the same passkey is refused: _"Key … is not allowed to write to the log"_. Seen in
  belege's restore (belege#259) and in simple-todo's archived01, a phone restoring a laptop's
  archive (simple-todo#79). The wrapper re-checks a refused webauthn identity the way an uncached
  one would be: `isIdentity`, the id signature over the public key, this provider's binding. Other
  providers' identities and anything failing those checks stay refused. Upstream
  orbitdb/orbitdb#1258; to be removed once OrbitDB keys its cache by identity hash (#90).

## 0.10.0

An identity that is nobody's passkey, so that every security key of an owner can write as the same
one; and the varsig registration's half of 0.9.1's fix, which #83 had entered under 0.9.1 after
0.9.1 was already published from #81.

### Added

- **`createSecretSigner(secret, { info })`**: an Ed25519 signer derived from at least 32 bytes of
  secret with HKDF-SHA-256 under `info`, its DID the key's `did:key`. Kept in a vault
  (`createVault`), the secret gives every key that opens a slot the same identity — the root of a
  database's `OrbitDBAccessController`, which OrbitDB fixes at creation and a passkey identity
  would hold for good. In `./standalone` and `./keystore` as well.
- **`OrbitDBWebAuthnIdentityProviderFunction({ signer })` needs no `webauthnCredential`.** A signer
  is the whole identity, and no passkey stands behind it. Without either, the provider refuses
  instead of failing on the missing credential.

### Fixed

- The varsig registration — `WebAuthnVarsigProvider.createCredential`, `createWebAuthnSigner` and
  the signers built on it, and `createWebAuthnEd25519Credential` — honours `authenticatorType` too,
  which it dropped the same way (#83). It still requires user verification: its code asked for
  `'preferred'`, which never reached the browser either, and a varsig signature without the UV flag
  is refused when it is made and when it is verified.

### Changed

- `createEd25519DidFromPublicKey` lives in `src/keystore/` and is re-exported from where it was, so
  the main entry can build a `did:key` without importing the worker client.

## 0.9.1

`createCredential` honours the choice of authenticator that its options, its types and
`docs/API.md` have offered all along.

### Fixed

- `authenticatorType` (`'platform'`, `'cross-platform'` or `'any'`) and its WebAuthn name
  `authenticatorAttachment` reach the browser. Since 0.2.8 neither did: `buildAuthenticatorSelection`
  dropped them, so the request named no attachment and the browser offered every kind of
  authenticator, a security key as much as the device's own — though the code asked for
  `'platform'`. That stays the default, so nothing changes for a caller that passes neither.
- An unknown value, or the two disagreeing, is a `TypeError` before anyone is asked, instead of
  being ignored.

Tested in Chromium with a virtual authenticator on the USB transport: offered by default, asked for
with `'cross-platform'`, never asked with `'platform'`. The vault test from 0.9.0 now also runs with
two such security keys.

## 0.9.0

What applications kept writing for themselves, once and here: one read of the PRF output for every
key an application derives from it, and a vault, so that a second security key can open what the
first one sealed. Nothing changes for code that does not call it, and every derivation that exists
today gives the same bytes.

### Added

- **`readPrfOutput(credential, options?)`**: one assertion, the PRF output. It always asks with a
  fixed input — the credential's own, else the relying party's from `prfInputForRelyingParty` —
  and never with a random one, whose answer would never come back. `PrfUnavailableError` when the
  authenticator has no PRF; a refused prompt stays the browser's `NotAllowedError`.
- **`deriveSubkey(prfOutput, info, { length })` and `deriveAesKey(prfOutput, info)`**: HKDF-SHA-256
  with an empty salt, as bytes or as a non-extractable AES-GCM key. They give the same bytes as the
  HKDF that Le-Space/belege, Le-Space/invoice and simple-todo's escrow01 each wrote themselves, and
  as this package's signing-key derivation, which now runs on them. Vectors from all four are
  tests.
- **Vaults**: `createVault`, `openVault`, `addSlot`, `removeSlot`, `replacePayload`, `slotIdFor`
  and `VaultError`. A random vault key seals the payload, and each registered authenticator gets a
  slot holding that key, sealed under a key from its own PRF output, so any of them opens the
  vault. The record is plain JSON with nothing secret in the clear; every ciphertext is bound to
  the vault id and every slot to its authenticator. Removing a slot revokes nothing already
  opened. Tested in Chromium with two virtual authenticators, each with its own PRF secret, as two
  YubiKeys have.
- **`prfOutput`**, an identity-provider option: the OrbitDB signing key is derived from a PRF
  output the application already read, so unlocking its data and creating the identity cost one
  touch instead of two. It is the same key the provider derives when it asks itself.
- All of it in `./standalone` as well, and declared in `types/`.

### Changed

- `extractPrfSeedFromCredential` says on the console when it has no `prfInput`: it then asks a
  random question, and the seed it returns never comes back. What it returns is unchanged.
- `types/index.d.ts` declared `extractPrfSeedFromCredential` as synchronous and returning bytes. It
  is async and returns `{ seed, source }`, as `types/standalone.d.ts` already said.
  `PrfUnavailableError` is now declared in the root types as well.

## 0.8.0

Two functions for wallets, and nothing that changes for anyone else. They were written against
0.5.4 on 16 September and vendored into simple-todo's `escrow01` as `0.5.5-p256.8366ed8`, but
never pushed or released until now — which is why 0.6.0 and 0.7.0 do not have them, and why #70
took their absence for a removal.

### Added

- **Passkey primitives for wallets**, in `./standalone` (#60). A smart
  account that verifies P-256 WebAuthn signatures on-chain — Uniswap's
  Calibur, through webauthn-sol — can use the identity's passkey, without
  the wallet duplicating key extraction and DER parsing or creating a
  second passkey when it cannot recover the key.
  - `getP256CredentialDescriptor(credential)` returns
    `{ credentialId, rawCredentialId, x, y, rpId, userVerification }`, with
    `x` and `y` as 32-byte big-endian `Uint8Array`s, from either credential
    shape, a stored or JSON copy, or a P-256 `did:key` alone (a varsig DID
    holds the key compressed). It returns `null` for RS256 and Ed25519 keys,
    for anything unreadable, and for the placeholder `createCredential`
    writes when it cannot read the public key — also once that has lost its
    `synthetic` flag, which largeBlob metadata does not carry: the point has
    to lie on the curve.
  - `signP256Challenge(descriptor, challenge)` signs exactly 32 bytes, with
    `allowCredentials` pinned to the descriptor whatever the discoverable
    credential policy, and user verification required. It refuses an
    assertion whose `rawId` differs and returns
    `{ authenticatorData, clientDataJSON, challengeIndex, typeIndex, r, s }`:
    `r` and `s` left-padded to 32 bytes, `s` normalised to low-s, and the
    indices as the byte offsets of `"type":"webauthn.get"` and
    `"challenge":"…"` that webauthn-sol reads. The signature is verified
    against `x`/`y` before it is returned.

### Changed

- `createCredential` returns `rpId` on both paths, and a stored varsig
  (hardware signer) credential keeps it. An assertion has to name the rpId
  the credential was registered under, which need not be the page's
  hostname.

## 0.7.0

**One breaking change, in the function 0.6.0 added.** `restoreIdentityFromAuthenticator()`
returned the credential id as bytes, under `credentialId` — the name the rest of this package
uses for the base64url text. An application that passed the bytes on as `rawCredentialId`, and
so gave the provider no text, got a third touch of the key and then an exception: `WebAuthn
signing error: Cannot read properties of undefined (reading 'substring')`. That happened on two
phones on 21 September, in funkpost's recovery page.

- `credentialId` is now the base64url **text** and `rawCredentialId` the **bytes**, as
  `WebAuthnCredentialInfo` has always typed them.
- New: `credential`, the credential the provider takes as it is —
  `OrbitDBWebAuthnIdentityProviderFunction({ webauthnCredential: restored.credential })`.
- The provider derives either form of the id from the other, so a credential that brings only
  one of them signs instead of failing after the touch.
- `sign()` no longer builds a debug line from a field that may be missing.

**Migrating from 0.6.0:** read the bytes from `restored.rawCredentialId` instead of
`restored.credentialId`, or hand `restored.credential` to the provider.

**Tested now:** the step after the restore — giving the identity to OrbitDB and signing with it
— which no test reached before. Both new tests fail on 0.6.0, one of them with the exception
above, word for word.

## 0.6.0

An identity can be restored on a second device with **nothing stored**: two
touches of the same passkey give back the DID and the signing key, so
largeBlob and `localStorage` become a convenience rather than the only road.
Measured on two phones with one YubiKey before it was written (#61).

Nothing existing moves: a credential registered before this keeps the PRF
input it was made with, and the identity it derives is unchanged. Credentials
registered from here on are asked the input every device can compute, which is
what makes the restore work. Two behaviours do change — `getPrfOutput()` now
falls back to that derivable input instead of returning `null` when a
credential has none stored, and `createDID()` throws instead of inventing a
"base58-like" identifier when it cannot encode a key.

### Added

- **An identity can be restored on a device that has stored nothing** (#61).
  `restoreIdentityFromAuthenticator()` touches the same passkey twice: once
  with user verification and the PRF input every device can compute, once for a
  second signature. Two ECDSA signatures admit exactly one common public key —
  which an assertion does not carry, and which is why the identity metadata has
  had to live in largeBlob or `localStorage` until now. From it: the DID, and
  the signing key derived from the PRF output with the DID mixed in. The pieces
  are exported on their own as well: `prfInputForRelyingParty()`,
  `recoverPublicKey()` and `recoverPublicKeyCandidates()`.

  Measured on hardware before it was written — one YubiKey, a Galaxy Fold 5 and
  a Galaxy A57, 2026-09-19: the same PRF value on both phones, the same DID
  recovered from two signatures, the same derived signing key. What of that is
  machine-checkable runs in `tests/webauthn-recovery.test.js`, against a
  software authenticator with a real P-256 key.

  Nothing stands in for a missing PRF: an authenticator without it gets a
  refusal, because an identity derived from something else is a different
  identity that looks like success.

### Changed

- **The PRF input is now fixed per relying party** instead of drawn at random
  per credential (#61). It was stored with the credential metadata, so the
  derived signing key — and with it the identity — was reachable only from the
  device that kept that metadata; a second device asking the same authenticator
  a different question got a different answer. The input is not a secret, the
  output is. Credentials registered earlier keep working: their stored input is
  still used when there is one, and `getPrfOutput()` now falls back to the
  derivable input instead of giving up when there is none.
- **`createDID` refuses a key it cannot encode.** Its `catch` built a
  "base58-like" identifier out of the same coordinates: a string that looked
  like a DID, was not `did:key`, and could not be reproduced by anything else
  reading that key — including this library on another device. It throws now.

### Changed

- CI now runs all 22 test files. Eight never ran there: `identity-forgery`,
  `p256-signature-shapes`, `session-keystore`, `webauthn-debug-log`,
  `webauthn-extension-support`, `webauthn-user-handle`,
  `webauthn-varsig-challenge` and `worker-signer`. They were listed in
  `playwright.node.config.js`, which only the local `preversion` and
  `prepublishOnly` hooks ran, while `release.yml` publishes with
  `--ignore-scripts` because CI is its gate — so no automated gate ran them
  before a release. CI now runs that config in one step, before installing
  browsers; `standalone-toolkit`, `webauthn-attestation-parsing` and
  `webauthn-two-peer-replication` lose their separate steps, which booted a
  demo server they do not use.
- `identity-forgery` did not load in a clean install. It imported `concat`
  from `uint8arrays`, which this package does not declare; only a hoisted
  `node_modules` (`node-linker=hoisted`) made it resolvable. It now takes
  `concat` from `iso-base/utils`, a declared dependency.
- `scripts/check-ci-runs-every-test.mjs` fails CI when a file in `tests/` is
  selected by no step. This is the second time suites went unrun: 0.4.0 found
  five.

## 0.5.4

Fixes a verification bug that refused about one P-256 passkey identity in
128 at every peer, since 0.5.2 (see _Fixed_). Upgrade if you use P-256
passkeys, which is most platform authenticators.

**Upgrade note.** `encryptKeystore` no longer falls back to the credential
id when the authenticator has no PRF: `wrapSKWithPRF`/`unwrapSKWithPRF`
throw `PrfUnavailableError`, and `extractPrfSeedFromCredential` returns
`{ seed: null, source: 'none' }`. The credential id sits in localStorage in
clear, so a key sealed that way was never sealed. An app that used
`encryptKeystore` with users whose authenticator has no PRF cannot unseal
their old key; those users get a fresh keystore DID. The default path and
varsig are unaffected.

### Added

- `signer` option and `createSessionKeystore({ signer })`: a key that signs
  elsewhere — typically a Web Worker — becomes the identity. The keystore
  answers for the signer's DID with a key object whose `sign()` calls the
  signer, OrbitDB signs through it, and no private key exists in the page.
  From the standalone toolkit, `client.deriveSigner(prfSeed)` derives an
  Ed25519 key from the passkey's PRF output inside the worker and returns
  only its DID and public key; `createWorkerSigner(client, { did, publicKey })`
  turns that into the signer.
- `createSessionKeystore()`: an OrbitDB keystore on memory storage. OrbitDB
  signs with whatever its keystore returns, and the default keystore writes
  every key to disk — so with `encryptKeystore` the unlocked key was sitting
  in IndexedDB unencrypted, and the sealed copy protected nothing after the
  first session. Hand this keystore to `Identities()` and the unlocked key
  lives in memory only; the provider warns when it is given any other.
- `provider.encryptionState`: `{ enabled, method | reason }`, so an app can
  show whether the key is actually sealed.

### Changed

- **No PRF, no seal.** When the authenticator returns no PRF output,
  `wrapSKWithPRF`/`unwrapSKWithPRF` throw `PrfUnavailableError` and
  `extractPrfSeedFromCredential` returns `{ seed: null, source: 'none' }`.
  They used to fall back to the raw credential id, which sits in
  localStorage in clear, so a key "wrapped with PRF" could be wrapped with
  nothing secret. The provider carries on without encryption in that case
  (`encryptionState.reason === 'prf-unavailable'`) and warns. Anything that
  relied on the `'credentialId'` source has to decide for itself now.
- A varsig identity's id is always derived from its public key.
  `createWebAuthnVarsigIdentity` used to let a stored `credential.did` win,
  so metadata recovered from largeBlob or localStorage — data anyone with
  access to either can edit — decided which DID an identity claimed.
  Verification would then refuse it (0.5.2+), but an app showed the wrong
  DID first.
- Both `createCredential` paths register with
  `largeBlob: { support: 'preferred' }`. Identity metadata is written to
  largeBlob after registration, and an authenticator only allows that for a
  credential created asking for it; without this the write was refused and
  recovery through "Use Existing Passkey" found nothing once localStorage
  was gone. A `required` set by the largeBlob encryption method stays.
- The largeBlob identity payload (`createDidLargeBlobPayload`, version 2)
  carries the credential's `prfInput`. Without it a recovered credential
  could name its DID but not re-derive its signing key, so a second device
  got a key of its own — the one thing the derived key exists to prevent.
  Version 1 payloads still parse.
- `clearIdentityProofs` is exported from the package root, so an app can
  forget an identity completely: credential metadata, stored identity
  assertion, keystore.

### Fixed

- **Genuine P-256 signatures were refused about once in 90.** An
  authenticator returns an ES256 signature as DER with minimal integers, so r
  or s can be 31 bytes long. The default path's identity binding unwrapped
  it with a helper that did not pad them back to 32, so about one passkey
  identity in 128 failed verification — at every peer, and permanently,
  because the proof is stored and reused (since 0.5.2). The varsig path had
  the same unwrap plus a second fault: the raw r‖s went to a verifier that
  takes DER, and one that started with 0x30 was parsed as DER and refused.
  Both now leave the conversion to `derToRawSignature`/`verifyP256Signature`
  from `iso-webauthn-varsig`. Found as a 2% flake in the forgery suite;
  `tests/p256-signature-shapes.test.js` forces each shape through the mock
  authenticator's new `signatureShape` option.
- The `/keystore` subpath exports `PrfUnavailableError`, which its type
  declarations already promised.
- Creating an encrypted keystore no longer unlocks it straight afterwards:
  the pair is already in memory, and the second prompt bought nothing.
- The static `OrbitDBWebAuthnIdentityProvider.createIdentity` created a new
  encrypted keystore on every call, replacing the sealed key; it now loads
  the existing one and creates only when there is none.

### Examples

- One module per option under `examples/shared/lib/options/`
  (`default-path.js`, `encrypted-keystore.js`, `varsig.js`) builds the
  identity for that option; the demos import them, and each is covered by
  the suite that drives its demo. The four scripted examples in
  `examples/*.js` are gone — none of them ran (Node globals in the browser,
  browser globals in Node, an import that did not exist), and no test ever
  executed them.
- The three demos share one stack (`examples/shared/lib/stack.js`) and one
  todo store. Each demo prefixes its IndexedDB stores with its own name, so
  "Reset DB" in one demo no longer wipes the other two on the shared
  GitHub Pages origin; the varsig demo's reset now waits for the deletes and
  closes the Level stores first, like the others already did. No more HTTP
  gateway fallback in the demos.
- `docs/EXAMPLE-SEQUENCES.md` rewritten around the three options, with the
  prompt counts the suites assert; `docs/WEBAUTHN-ENCRYPTED-KEYSTORE-INTEGRATION.md`
  no longer promises what `encryptKeystore` cannot do on the default keystore,
  and no longer names a `secretKey` option that does not exist.
- The encrypted-keystore demo gives OrbitDB a session keystore in both of its
  modes, so its "encrypted at rest" is true, and its worker mode is now the
  real signer: the key is derived from the passkey inside the worker and
  OrbitDB signs through it (`createWorkerSigner`, `signer` option). The
  archive the worker used to hand to the page, the probe panel beside the
  real signing, and the credential-id fallback are gone; the panel shows the
  signing backend, what is at rest and the prompt count.
- The default demo lets you pick the derived key's type (`signingKeyType`),
  shows the identity document's hash, the key in use and the number of
  WebAuthn prompts, and splits "Logout" (keeps the passkey metadata) from
  "Forget identity" (removes everything this device holds). Its own
  credential store dropped `prfInput`; it uses the library's now.
- One pnpm workspace for the three demos: one lockfile, one set of
  dependencies, `examples/shared` for what they share.
- The "Verified" badge is now the verdict of a real check — entry signature,
  identity block, DID binding, write list — and each demo carries a panel
  that runs the same verifier on two forgeries. The old badge compared the
  database's identity with itself.
- The varsig demo no longer honours `window.__PLAYWRIGHT__`; its browser
  test drives the real flow with a virtual authenticator, including
  recovery from largeBlob.
- Demo READMEs, the README's option table and SECURITY.md describe what the
  code does: which key signs, what sits at rest, how many prompts.

### Tests

- The mock authenticator returns DER-encoded P-256 signatures, as
  authenticators do. Raw r‖s starting with 0x30 (one in 256) was read as
  DER by the varsig decoder and refused.

## 0.5.3

### Security

- **Varsig identities could still be forged through
  `createWebAuthnVarsigIdentities()`**
  ([GHSA-326j-4cc3-4rrg](https://github.com/Le-Space/orbitdb-identity-provider-webauthn-did/security/advisories/GHSA-326j-4cc3-4rrg),
  left open by 0.5.2). 0.5.2 bound a varsig identity's id to the key that
  signs for it, but only in `verifyVarsigIdentity`. The verifier returned by
  `createWebAuthnVarsigIdentities()` — what OrbitDB's access controller
  calls when an app builds its identities with it, as the varsig demo does —
  still checked the two signatures against whatever key the identity
  carried, so a second user's passkey on the same origin could sign someone
  else's DID and be accepted as a writer under it. It now delegates to
  `verifyVarsigIdentity`. orbitdb-relay is not affected: it registers
  `verifyVarsigIdentity` directly.

### Added

- `signingKeyType: 'Ed25519'` derives the OrbitDB signing key as Ed25519
  instead of secp256k1 — still from the passkey's PRF output (HKDF-SHA256,
  domain-separated by DID and key type), so one passkey still yields one
  identity document on every device. The default stays secp256k1, and a
  keystore that already holds a key for the DID keeps it.

## 0.5.2

### Security

- **Identity verification checked shapes, not signatures**
  ([GHSA-326j-4cc3-4rrg](https://github.com/Le-Space/orbitdb-identity-provider-webauthn-did/security/advisories/GHSA-326j-4cc3-4rrg)).
  Four checks that decide whether an identity may speak for a DID verified
  nothing: the static `verifyIdentity` OrbitDB calls accepted any `did:key:` of
  type `webauthn`; `WebAuthnDIDProvider.verify()` accepted any proof with the
  right fields; varsig verification returned `true` whenever
  `window.__PLAYWRIGHT__` was set; and `verifyVarsigIdentity` never compared the
  id with the key signing for it. Anyone who knew a DID could write as it
  wherever write access was granted to that DID.

  `src/webauthn/proof-verification.js` now decides it. A credential DID (P-256)
  is bound through the WebAuthn assertion in `signatures.publicKey`, verified
  against the key the DID itself encodes. A keystore DID (Ed25519, secp256k1)
  must be exactly the key that signs. A varsig identity must carry the DID of
  its own key. The test-mode branches are gone from `src/`.

  **Check before upgrading** — three things that were accepted and now are not:
  - Entries written under `useKeystoreDID` by 0.5.1 or earlier. Those identities
    signed with a key unrelated to their DID (see _Fixed_), which makes their
    entries indistinguishable from forgeries, so upgraded peers refuse them.
    Identities with the default credential DID are unaffected.
  - Legacy 64-hex identity ids. They cannot be bound to any key.
  - `WebAuthnDIDProvider.verify(signature)` with one argument. It now needs the
    signed data and the public key: `verify(signature, data, publicKey)`.

### Fixed

- `useKeystoreDID` with `keystoreKeyType: 'Ed25519'` signed entries with a
  secp256k1 key. The provider stored its key under the credential's P-256 DID;
  OrbitDB looked it up under the keystore DID, found nothing and generated a
  fresh secp256k1 key, so only the DID was Ed25519. The key now goes under the
  DID OrbitDB looks it up by, encrypted and unencrypted.
- The Ed25519 demo kept `prfInput` across a reload as a plain object, which the
  browser refused as a PRF input; the worker's seed then fell back to the
  credential ID and its archive could no longer be opened.

### Tests

- `tests/identity-forgery.test.js`: every forgery above is refused, and beside
  each the genuine identity still passes. The browser suites use a Chromium
  virtual authenticator instead of mocks that signed with 64 zero bytes.

## 0.5.1

### Fixed

- The WebAuthn user handle is 64 random bytes instead of the UTF-8 of whatever
  the caller passes as `userId`. An authenticator keeps one discoverable
  credential per `(rp.id, user.id)` and **replaces** the previous one when both
  match — silently, with no prompt and nothing to undo. Deriving the handle from
  a typed name therefore meant two people registering as "anna" on a shared
  device destroyed each other's passkey, and with it the DID and every entry
  signed under it. The same happened to one person re-entering their usual name
  after clearing storage. WebAuthn L2 §5.4.3 also forbids putting personally
  identifying information in the handle, which a name or e-mail plainly is, and
  the handle is stored in the authenticator indefinitely.

  `userId` keeps its rightful place as `user.name`, the label the credential
  picker shows. It is a label only: it identifies nothing, two credentials may
  carry the same one, and nothing in this package looks a credential up by it.
  Closes #45.

  Nothing needs migrating. Recovery goes through discoverable credentials
  (`readLargeBlobMetadata` calls `get()` with no `allowCredentials`), or through
  an explicit credential ID where those are switched off — no path resolves a
  credential by handle, so credentials registered under the old scheme keep
  working untouched. The derived `did:key` comes from the credential's public
  key and does not change.

  Consumers should expect a behavioural difference: re-registering under a name
  that was used before now **adds** a passkey instead of replacing one. That is
  the point — a replaced passkey is data loss, a second entry is a choice — but
  it means the picker can show several, so `user.name` and `displayName` should
  be distinguishing enough to pick from. The new random handle is returned as
  `credential.userHandle` (base64url); the authenticator keeps its own copy, so
  storing it is optional.

- Actually write the secret key into `largeBlob`. The keystore record carried
  `secretKey: sk, // Will be moved to largeBlob` — and nothing ever moved it.
  That was the only occurrence of the field in `src/`, and
  `storeEncryptedKeystore()` serialises a fixed whitelist that does not include
  it, so the key was dropped at persist time. Choosing largeBlob therefore
  produced a keystore that worked for the session that created it and could
  never be unlocked again: on the next load `retrieveSKFromLargeBlob()` read a
  blob nobody had written and failed with "No largeBlob data found in
  credential".

  The key never reached disk in the clear — the whitelist saw to that — but the
  feature was inert. `writeSKToLargeBlob()` now performs the assertion that
  stores it (a blob can only be written during an assertion, never at
  registration, so this costs one extra prompt) and **throws unless the
  authenticator reports `written: true`**. Failing there beats persisting a
  record that cannot be opened.

- Carry the authenticator's own answer on the credential. `createCredential()`
  now records `extensionSupport` — what the authenticator agreed to during the
  ceremony — because the raw `PublicKeyCredential` does not survive past that
  function, so the answer is read there or lost. Client support is not
  authenticator support: measured on a macOS platform authenticator in Brave,
  the client advertises `hmacCreateSecret` while the authenticator refuses it
  and PRF works. Reading only the client is what left the demo offering
  hmac-secret and then failing at the ceremony, which is the failure originally
  reported in #9.

  The encrypted-keystore demo consumes it: methods the authenticator refused
  read "Browser yes, this passkey no" rather than "Supported", become
  unselectable, and a selection it cannot honour falls back automatically. It
  also no longer logs `encrypted: Yes (largeBlob)` off the back of the
  _requested_ options — that line reported intent as though it were outcome, so
  a failed write looked identical to a successful one. It now names the request
  and the authenticator's capability separately, so a mismatch is visible.

- Detect WebAuthn extensions by asking the browser instead of inspecting a
  prototype. `checkExtensionSupport()` tested
  `'largeBlob' in PublicKeyCredential.prototype` — but extensions are never
  properties of that interface, they arrive through
  `getClientExtensionResults()`. The test therefore returned `false` in every
  browser ever shipped, including those with complete support, and `hmacSecret`
  was hard-coded `false` beside it. Both together meant the encrypted-keystore
  demo disabled its own headline feature everywhere and could not be switched
  on at all.

  Measured on Chrome 148: the prototype probe answered `false` for `largeBlob`,
  `prf` and `hmacCreateSecret` while `getClientCapabilities()` reported all
  three `true`. Every extension name behaves the same way, so no browser could
  ever have passed. Closes #9.

  `checkExtensionSupport()` now reads `getClientCapabilities()` and reports
  `prf` alongside the other two. It also returns `known`, distinguishing "the
  browser says no" from "the browser cannot say" — callers must not treat the
  second as a refusal, or they disable a feature that may well work.

### Added

- `extensionSupportFromCredential(credential)` reads what the authenticator
  actually agreed to, from the registration response. This is the authoritative
  answer and the one worth persisting: a browser may support `largeBlob` while
  the security key in front of it does not, and only the ceremony settles that.
  `addLargeBlobToCredentialOptions()` takes an optional support level for the
  same reason — it stays `'required'` by default, because under `'preferred'`
  an unsupported authenticator yields a credential whose secret was silently
  never written.

### Changed

- The encrypted-keystore demo offers PRF as a keystore encryption method and
  prefers it, matching the library's own default since 0.4.0. It had hard-coded
  `largeBlob`, so it overrode that default and never exercised PRF at all.
  Methods the browser cannot vouch for are now labelled "Unknown" rather than
  "Not supported", and stay selectable.

## 0.5.0

### Breaking

- The varsig signing context moves into the signed payload, which **changes the
  bytes a credential signs**. Entries and identities produced by 0.4.x and
  earlier no longer verify, and peers running different major versions cannot
  replicate with each other — the whole set has to move together.

  The challenge used to be `SHA-256(label ‖ payload)`. That separated the three
  signing contexts, but it meant the challenge was no longer the hash of the
  payload, and the varsig WebAuthn draft has a verifier re-hash the payload and
  compare it against the challenge (step 5). Nothing outside this package could
  reproduce that value.

  The label itself is not the problem: one credential signs an identity, a public
  key and an oplog entry, and a signature over one must not be replayable as a
  signature over another. That separation cannot live in the varsig header
  either, because a WebAuthn signature only covers
  `authenticatorData ‖ SHA-256(clientDataJSON)` — anything carried beside the
  challenge is unauthenticated. So the context moves into the signed bytes:
  `bindContext()` frames it length-prefixed ahead of the payload, and the
  challenge becomes a plain SHA-256 multihash of those bytes. Both properties
  now hold — the three contexts still yield different challenges, and a spec
  verifier can reproduce the digest.

  The length prefix is load-bearing. Without it, context `a` with payload `bc`
  and context `ab` with payload `c` are the same bytes, so a chosen payload
  could absorb the label and sidestep the separation.

  This is a bet on a draft: ChainAgnostic/varsig#11 is still open with
  `webauthn-varsig-header = TODO`. If the draft settles differently, the wire
  format changes again.

- `iso-webauthn-varsig` moves to 0.3.0, which corrects the Ed25519 curve code in
  the varsig header from `0xed01` to `0xed`. `0xed01` is how the multicodec
  `ed25519-pub` is written in prose — but that is its _varint encoding_, and
  using it as the code meant emitting 60673, which no other implementation reads
  as Ed25519. Ed25519 varsigs written by earlier versions do not decode.
  **P-256 bytes are unchanged by this second break**, so P-256 deployments are
  affected only by the challenge change above.

### Migration

Nothing carries over automatically. Re-register credentials and re-create any
database whose entries were signed under 0.4.x, and upgrade every peer —
including relays that verify identities — in one step rather than gradually.

## 0.4.2

### Fixed

- Restore debug logging in the browser. `weald`, which `@libp2p/logger` uses,
  does `import { ms as humanize } from 'ms'` — a named export that only exists
  in `ms@3`+. All three demos pinned `ms` to `2.1.3`, which is CommonJS with no
  named export, so the import resolved to `undefined` and the first debug call
  threw `TypeError: (0, import_ms2.ms) is not a function`. Enabling `DEBUG` in a
  browser therefore crashed credential creation outright. Dropping the pin lets
  `weald` resolve the version it declares.

  This is why `webauthn-logging-e2e` had been failing continuously: it is the
  only suite that sets `localStorage.debug`, so it was the only one to reach the
  broken path.

- Clear the production dependency advisories. `iso-web > iso-kv > conf > ajv`
  carried four high `fast-uri` advisories and one moderate `ajv` one; the scoped
  overrides `conf>ajv` and `ajv>fast-uri` resolve it. Scoped deliberately: a
  blanket `ajv` override also hits ESLint, which needs ajv 6 and dies on the
  removed `missingRefs` option.
  `pnpm audit --prod` now reports nothing, so the enforced CI gate moves from
  `critical` to `moderate`.
- Stop writing WebAuthn credentials to the console. `logWebAuthnResponse()` dumped
  the whole credential — `rawId`, `attestationObject`, `clientDataJSON`,
  `signature`, `getPublicKey()` and `getClientExtensionResults()` — on every
  `navigator.credentials.create()` and `.get()`, unconditionally and in
  production code paths. Two things made that more than noise: extension results
  can carry the PRF output, which is what both the keystore encryption and (since
  0.4.1) the OrbitDB signing key derive from, and `rawId` is a stable per-user,
  per-RP identifier that landed in any console capture or session replay the
  embedding app happened to run. Replaced by a single shared helper that logs
  shape only — byte lengths, presence flags and the names of the extensions that
  returned results — behind the package debug logger, so it is silent unless
  `DEBUG=orbitdb-identity-provider-webauthn-did*` is set. Closes #22.
- Keep the demos' P2P component out of the server render. Turning on `ssr`
  so prerendering emitted real content also meant `+page.svelte` was evaluated
  in Node, and it imported the libp2p stack at module scope — reaching
  `@libp2p/webrtc` and its native `node-datachannel` binding, which the demos
  do not build. The dev server returned 500 for every request. The component is
  loaded in the browser only now; the shared shell still renders server-side, so
  prerendering keeps producing a real title and description.

### Changed

- Route the remaining informational `console.log` output through the debug
  logger. A library should not print unconditionally; `console.error` and
  `console.warn` stay as they are, so genuine failures remain visible. `src/`
  went from 61 `console.*` calls to 16, none of them `console.log`.
- Deduplicate three byte-identical copies of the WebAuthn debug helper into
  `src/webauthn/debug-log.js`.

## 0.4.1

### Added

- Derive the OrbitDB signing key from the passkey PRF output instead of letting
  the keystore generate a random one. `Identities.createIdentity` takes
  `keystore.getKey(id) || keystore.createKey(id)`, and `createKey` is random, so
  the same passkey previously produced a different `publicKey` and
  `signatures.id` — and therefore a different identity document — on every
  device. Seeding the keystore during `getId()`, the last point before OrbitDB
  asks for the key, makes the whole document reproducible: one block to keep
  retrievable for a DID instead of one per device, and a device that loses its
  keystore while keeping the passkey reconstructs the same identity rather than
  minting another. Needs no change to `@orbitdb/core`.
- `createCredential()` now requests the PRF extension even when the keystore is
  not encrypted, and stores the input. Without a stored input the output would
  differ per call, so a credential registered without one can never get a
  reproducible identity. Requesting it is harmless where unsupported.

### Notes

- Falls back cleanly. No PRF support, no stored input, or a refused assertion
  leaves the keystore to generate its own key — 0.4.0 behaviour, stable per
  device but not across devices. Opt out with
  `deriveSigningKeyFromPrf: false`.
- An existing keystore key is never replaced. Swapping it under a device that
  already has history would mint a second document for the DID, which is what
  this avoids. Installs upgrading from 0.4.0 keep their key; fresh installs get
  a reproducible identity.
- Costs one extra assertion the first time an identity is created on a device.
  The key is persisted, so later loads do not repeat it.

## 0.4.0

### Breaking

- WebAuthn credentials now yield the authenticator's actual public key, so the
  derived `did:key` **changes** for anyone who registered against 0.3.x or
  earlier. Existing OrbitDB identities keyed on the old DID will not match, and
  databases gated on it become unwritable under the new DID. `extractPublicKey()`
  never took its intended path: `cbor-web` returns byte strings as views into
  the enclosing buffer, so reading `credentialIdLength` through `authData.buffer`
  without honouring `byteOffset` read bytes from inside `rpIdHash` and yielded
  43690 for every credential. The COSE slice was then empty, `cbor` threw
  `Insufficient data`, and the `catch` silently returned a synthetic key derived
  from `SHA-256(credentialId)`.

### Fixed

- Keep the identity document stable across reloads. `signIdentity()` reuses the
  proof it already produced instead of running a fresh WebAuthn assertion, which
  changed `signatures.publicKey` — and therefore the content address of the
  identity document — on every page load. Peers then dropped entries:
  `verifiedIdentitiesCache` in `@orbitdb/core` is keyed on the deterministic
  `signatures.id`, so two documents from one keystore collide on a single cache
  entry and `isEqual()` rejects whichever was not verified first. The symptom was
  a database replicating some entries and silently never receiving the rest.
- Remove the `timestamp` field from the proof envelope and the 24-hour expiry
  check that read it. Both were wrong for a value embedded in content-addressed,
  permanent history: the timestamp changed the document hash on every call, and
  the expiry would have invalidated the identity behind every entry ever signed
  under it. Compatible in both directions — proofs that still carry a timestamp
  verify fine, and 0.3.1 verifying a proof without one computes `NaN`, which
  fails its `> maxAge` test.
- Prefer `response.getPublicKey()` (WebAuthn L2) over parsing the attestation
  object, and correct the parser: honour `byteOffset`, validate the AT flag,
  bounds-check `credentialIdLength`, and decode only the first CBOR item so
  trailing extension data (the ED flag, set when PRF is requested) no longer
  throws. The synthetic fallback is now marked `synthetic: true`.
- Fix an ambiguous locator in `ed25519-keystore-did`: `getByLabel` matches
  substrings, and the demo's worker toggle is labelled
  "Use worker-backed Ed25519 keystore".

### Added

- Two-peer OrbitDB replication tests: real libp2p over loopback TCP, Helia with
  bitswap, gossipsub, two OrbitDB instances, driven by a software WebAuthn
  authenticator with a real P-256 keypair, an incrementing signature counter and
  randomised signatures. Covers identity-document stability across reloads,
  replication of entries written before and after a reload, and that two devices
  sharing a passkey keep distinct, independently valid identities.
- Attestation-parsing unit tests: credential ID lengths 16/20/32/64/128,
  trailing extension data, missing AT flag, non-P-256 COSE keys and truncated
  coordinates. 13 of the 14 fail against 0.3.1.

### Changed

- CI now runs all eleven test files. Five never ran: `webauthn-unit`,
  `webauthn-verification`, `standalone-toolkit`, `ed25519-keystore-did` and
  `simple-encryption-integration`. `webauthn-unit` imports through Vite's `/@fs`
  endpoint, which only the dev server exposes, so its step runs against `dev`
  rather than the `preview` build CI otherwise uses.
- Publishing moves into CI. A `v*` tag runs the full suite and then publishes
  via npm Trusted Publishing (OIDC), with provenance. A manual run defaults to a
  check mode that verifies tag/version agreement and packaging without
  publishing.
- `test:ci`, which `preversion` and `prepublishOnly` run, now points at the
  Node-context suites via `playwright.node.config.js` — 32 tests in about ten
  seconds. It previously ran `webauthn-verification` alone: five tests that check
  regexes against hardcoded DID literals and one fully mocked database object,
  none of which creates a credential, touches the keystore or opens an OrbitDB.
- Restore the `security-audit`, `package-validation` and `notify` jobs. The
  enforced audit gate is `--prod --audit-level=critical`; auditing the full tree
  at `moderate` reports 86 advisories from the helia and libp2p dev tree, and
  even `--prod` reports 5 through `iso-web > iso-kv > conf > ajv`, so both wider
  audits run informational until that chain is bumped.

### Also shipping in this release

Entries that had accumulated under Unreleased since 0.3.1:

- Add `SECURITY.md` with vulnerability reporting and supported-version policy.
- Rename `changes.md` to `CHANGELOG.md` and include it in the published package.
- Add public TypeScript declarations for the root, standalone, verification,
  and keystore package entrypoints.
- Add `docs/API.md` and expose `@le-space/orbitdb-identity-provider-webauthn-did/keystore`
  as a typed package subpath.
- Remove the Vite node polyfill plugin from production dependencies, update
  the varsig support stack to `iso-web@^3.1.2`, and verify
  `npm audit --omit=dev` reports zero production advisories.
- Re-enable the CI lint step and verify `pnpm run lint` passes.
- Add shared public constants and catchable error classes for WebAuthn,
  keystore, and varsig flows.
- Add root Prettier scripts, ignore rules, and a CI formatting check.
- Add `CODE_OF_CONDUCT.md` and include it in the published package.

## 0.3.1

- Bump package metadata to `0.3.1` and create the clean release tag after
  the post-`0.3.0` CI fixes landed.
- Update example lockfiles so all demos install successfully with
  `pnpm install --frozen-lockfile`.
- Fix Playwright web server startup by passing Vite `preview`/`dev` arguments
  directly, avoiding CI timeouts waiting for the wrong port.
- Update GitHub Actions to current action majors:
  `actions/checkout@v7`, `pnpm/action-setup@v6`, `actions/setup-node@v6`,
  and `actions/upload-artifact@v7`.
- Verify the release commit with GitHub Actions:
  root frozen install, all three example frozen installs, all three example
  builds, WebAuthn focused tests, logging E2E, integration E2E, varsig E2E,
  encrypted-keystore tests, and Ed25519 encrypted-keystore E2E.
- Verify the package tarball with `npm pack --dry-run`; the package reports
  `@le-space/orbitdb-identity-provider-webauthn-did@0.3.1` with 27 published
  files.

## 0.3.0

- Upgrade the OrbitDB stack to `@orbitdb/core@^4.0.0`.
- Upgrade Helia to `helia@^7.0.1` and add the current Helia service packages:
  `@helia/libp2p`, `@helia/http`, and `@helia/bitswap`.
- Upgrade libp2p to `libp2p@^3.3.4` and the current scoped packages,
  including `@libp2p/gossipsub@^16.0.3`, `@libp2p/identify@^4.1.8`,
  `@libp2p/websockets@^10.1.15`, `@chainsafe/libp2p-noise@^17.0.0`,
  and `@chainsafe/libp2p-yamux@^8.0.1`.
- Confirm the gossipsub stream-registry fix from
  `libp2p/js-libp2p#3531` is included via `@libp2p/gossipsub@16.0.3`.
- Port all Svelte examples to the OrbitDB 4, Helia 7, and libp2p 3 stack:
  `webauthn-todo-demo`, `ed25519-encrypted-keystore-demo`, and
  `webauthn-varsig-demo`.
- Update example libp2p configuration for the v3 `connectionEncrypters`
  option and current `withLibp2p`, `withHTTP`, and `withBitswap` Helia setup.
- Update OrbitDB identity and keystore integration for the current OrbitDB 4
  public APIs, including keystore key generation/storage.
- Replace older dynamic codec/hash imports with static multiformats imports
  where needed.
- Remove obsolete local OrbitDB patches.
- Clean up known Vite/polyfill build warnings in the examples.
- Fix varsig verification edge cases for replicated entries, mixed
  worker/hardware verification, and Node relay default exports.

## 0.2.10

- Release metadata update after varsig verification and worker/hardware
  compatibility fixes.

## 0.2.9

- Version metadata update after discoverable passkey recovery work.

## 0.2.8

- Add discoverable passkey recovery flows.
- Add worker-backed keystore demo coverage and fix the worker keystore demo
  build.
- Export varsig verification, identity storage, and
  `wrapWithVarsigVerification`.
- Stabilize Chromium E2E/unit coverage and align Ed25519 keystore tests.
- Sync docs, format the codebase, and restrict CI Playwright runs to Chromium.

## 0.2.6

- Release metadata update for the standalone compatibility series.

## 0.2.5

- Add standalone compatibility fallback release.

## 0.2.4

- Re-enable encrypted-keystore CI and stabilize demo checks.
- Sync pnpm lockfile with package dependencies.
- Run CI on pushes to all branches.
- Merge the standalone WebAuthn toolkit feature branch.

## 0.2.3

- Add reusable standalone WebAuthn worker and varsig toolkit exports.
- Restore ucanto signer metadata and add issuance regression coverage.
- Stabilize WebAuthn unit harness and mock credentials.
- Finalize standalone toolkit integration and README updates.
- Refresh pnpm lockfile.

## 0.2.2

- Ship patch-package in dependencies so postinstall works for consumers.

## 0.2.1

- Add WebAuthn varsig demo E2E coverage and test-mode stubs for CI.
- Update CI to focus on Chromium-only runs and disable failing encrypted keystore tests.
- Add @libp2p/crypto dependency and update lockfile.
- Publish varsig demo build to Storacha and link in README.

## 0.2.0

- Switch iso dependencies to the published `@le-space` fork and pin `@le-space/iso-did@2.1.2`.
- Restore unscoped `iso-web` from npm to satisfy `iso-did` runtime deps.
- Document forked iso packages used for WebAuthn varsig support.
- Clarify Varsig vs keystore-based DID paths and reference the example demos.

## 0.1.0 (preview)

- Initial preview release with WebAuthn DID and varsig provider.
