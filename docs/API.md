# API Reference

This package is JavaScript-first and ships TypeScript declarations for the
public API surface:

- root export: `@le-space/orbitdb-identity-provider-webauthn-did`
- standalone export: `@le-space/orbitdb-identity-provider-webauthn-did/standalone`
- keystore export: `@le-space/orbitdb-identity-provider-webauthn-did/keystore`
- vault export: `@le-space/orbitdb-identity-provider-webauthn-did/vault`
- vault hand-over export: `@le-space/orbitdb-identity-provider-webauthn-did/vault/handover`
- verification export: `@le-space/orbitdb-identity-provider-webauthn-did/verification`

## Root Export

```js
import {
  WebAuthnDIDProvider,
  OrbitDBWebAuthnIdentityProviderFunction,
  WebAuthnVarsigProvider,
  createWebAuthnVarsigIdentity,
  configureWebAuthn,
  KEYSTORE_ENCRYPTION_METHODS,
  WebAuthnAuthenticationError,
  generateSecretKey,
  encryptWithAESGCM,
} from '@le-space/orbitdb-identity-provider-webauthn-did';
```

### WebAuthnDIDProvider

Creates and uses WebAuthn-backed DID credentials.

#### `WebAuthnDIDProvider.isSupported()`

Returns `true` when the current browser exposes the WebAuthn APIs required by
this package.

```js
if (!WebAuthnDIDProvider.isSupported()) {
  throw new Error('WebAuthn is not available');
}
```

#### `WebAuthnDIDProvider.isPlatformAuthenticatorAvailable()`

Checks whether a platform authenticator such as Face ID, Touch ID, or Windows
Hello appears to be available.

```js
const available = await WebAuthnDIDProvider.isPlatformAuthenticatorAvailable();
```

#### `WebAuthnDIDProvider.createCredential(options)`

Creates a WebAuthn credential and extracts the public key from registration
attestation.

Options:

- `userId?: string`
- `displayName?: string`
- `domain?: string`
- `encryptKeystore?: boolean`
- `keystoreEncryptionMethod?: 'prf' | 'largeBlob' | 'hmac-secret'`
- `discoverableCredentials?: boolean`
- `authenticatorType?: 'platform' | 'cross-platform' | 'any'` — which
  authenticators the browser offers: the device's own (Touch ID, Windows
  Hello, a phone's screen lock), a security key or another phone, or every
  kind. `'any'` is the default and names none in the request.
- `authenticatorAttachment?: 'platform' | 'cross-platform'` — the WebAuthn name
  for the same choice. Giving both with different values, or a value neither
  knows, throws a `TypeError` before anyone is asked.
- `prfInput?: Uint8Array | ArrayBuffer` — the PRF input asked at registration
  and kept as `credential.prfInput`; `prfInputForRelyingParty(domain)` by
  default. See [A relying party shared with another application](#a-relying-party-shared-with-another-application).

Before 0.9.1 both were listed here and neither reached the browser: the request
named no attachment, so every kind of authenticator was offered — a YubiKey as
much as the device's own. That is still the default.

```js
const credential = await WebAuthnDIDProvider.createCredential({
  userId: 'alice@example.com',
  displayName: 'Alice',
  encryptKeystore: true,
  keystoreEncryptionMethod: KEYSTORE_ENCRYPTION_METHODS.PRF,
});
```

Returns a credential info object containing:

- `credentialId`
- `rawCredentialId`
- `publicKey`
- `rpId` (the relying party the credential is registered under)
- `userId`
- `displayName`
- `attestationObject`
- optional `prfInput`

### Constants And Errors

Shared constants are exported for storage keys, identity types, key types,
WebAuthn client-data types, cryptographic algorithm names, and keystore
encryption methods:

- `IDENTITY_TYPES`
- `KEY_TYPES`
- `KEYSTORE_ENCRYPTION_METHODS`
- `STORAGE_KEYS`
- `WEBAUTHN_CLIENT_DATA_TYPES`
- `CRYPTO_ALGORITHMS`
- `DID_KEY_PREFIX`
- `ERROR_CODES`

Catchable error classes extend `WebAuthnIdentityError` and expose a `code`
property:

- `WebAuthnNotSupportedError`
- `WebAuthnCredentialError`
- `WebAuthnAuthenticationError`
- `WebAuthnVerificationError`
- `KeystoreEncryptionError`
  - `PrfUnavailableError` (`PRF_UNAVAILABLE`) — the authenticator answered
    without a PRF output
  - `VaultError` — a vault refused; see [Vaults](#vaults)
- `VarsigVerificationError`

```js
try {
  await WebAuthnDIDProvider.createCredential();
} catch (error) {
  if (error instanceof WebAuthnAuthenticationError) {
    // User cancelled or authenticator authentication failed.
  }
}
```

#### `WebAuthnDIDProvider.createDID(credentialInfo)`

Creates a `did:key` DID from a WebAuthn P-256 public key.

```js
const did = await WebAuthnDIDProvider.createDID(credential);
```

#### `new WebAuthnDIDProvider(credentialInfo)`

Creates a signer instance from credential metadata.

```js
const provider = new WebAuthnDIDProvider(credential);
const signature = await provider.sign(new TextEncoder().encode('hello'));
const valid = await provider.verify(signature, data, credential.publicKey);
```

### OrbitDB Identity Provider

#### `registerWebAuthnProvider()`

Registers the WebAuthn identity provider with OrbitDB.

```js
registerWebAuthnProvider();
```

#### `OrbitDBWebAuthnIdentityProviderFunction(options)`

Creates an OrbitDB identity provider instance.

```js
const identity = await identities.createIdentity({
  provider: OrbitDBWebAuthnIdentityProviderFunction({
    webauthnCredential: credential,
  }),
});
```

Options, as `src/keystore/provider.js` reads them:

- `webauthnCredential` — the credential from `createCredential`, a stored
  copy, or `restoreIdentityFromAuthenticator().credential`. Required unless
  `signer` is given; without either the provider throws a `TypeError`.
- `signingKeyType` — `'secp256k1'` (default) or `'Ed25519'`: the type of the
  signing key derived from the PRF output. Any other value throws. A key
  already in the keystore for the DID is kept, whatever its type.
- `deriveSigningKeyFromPrf` — `true` by default: derive the signing key from
  the passkey's PRF output, at the cost of one assertion the first time an
  identity is created on a device. `false` leaves it to the keystore, which
  generates a random secp256k1 key that stays on that device.
- `prfOutput` — a PRF output already read with `readPrfOutput`, or the one
  `restoreIdentityFromAuthenticator()` returns, so the signing key costs no
  second touch; see
  [One touch for the data and the identity](#one-touch-for-the-data-and-the-identity).
  A `Uint8Array` of at least 32 bytes, or the provider throws a `TypeError`.
  Unused with `signer`, `useKeystoreDID` or `deriveSigningKeyFromPrf: false`,
  and once the keystore holds a key for the DID.
- `useKeystoreDID` — `false` by default. `true` makes the DID the `did:key` of
  a key in the keystore, which also signs the entries (the keystore DID). It
  needs `keystore`: without one the provider returns the passkey DID.
- `keystore` — `null` by default. The OrbitDB keystore, the same one given to
  `Identities()`. `useKeystoreDID` needs it; the default path uses the
  keystore OrbitDB passes to `getId()` and falls back to this one.
- `keystoreKeyType` — `'secp256k1'` (default) or `'Ed25519'`: the type of the
  keystore DID's key. Only with `useKeystoreDID`.
- `encryptKeystore` — `false` by default. Seals the keystore DID's key with the
  passkey, so it takes effect only with `useKeystoreDID` and `keystore`.
  `provider.encryptionState` says whether it was sealed.
- `keystoreEncryptionMethod` — `'prf'` (default), `'largeBlob'` or
  `'hmac-secret'`.
- `signer` — `null` by default. A key that signs elsewhere,
  `{ did, type: 'Ed25519', publicKey, sign(data) }`, from `createWorkerSigner`
  or `createSecretSigner`. The identity is its DID, and nothing asks a
  passkey. Give `Identities()` the keystore from
  `createSessionKeystore({ signer })`: `getId()` throws when the keystore
  has no key under the signer's DID.

`keyType` and `usePersistentKey`, listed here before, are not options: the
provider never read either.

### WebAuthn Configuration

#### `configureWebAuthn(config)`

Sets global WebAuthn request policy.

```js
configureWebAuthn({
  discoverableCredentials: true,
  userVerification: 'required',
});
```

#### `getWebAuthnConfig()`

Returns the current WebAuthn config.

#### `resetWebAuthnConfig()`

Restores default WebAuthn config.

### Identity Restore

#### `restoreIdentityFromAuthenticator(options?)`

Reconstructs an identity on a device that has stored nothing — a second device,
or the same one after its profile was cleared. Two touches of the same passkey:
the first is asked with the relying party's fixed PRF input, the second signs
another challenge, and the two signatures together give back the credential's
public key, which a single assertion does not carry. The DID follows from that
key, and the signing key from the PRF output with the DID mixed in.

```js
import { restoreIdentityFromAuthenticator } from '@le-space/orbitdb-identity-provider-webauthn-did';

const restored = await restoreIdentityFromAuthenticator({
  onTouch: ({ touch, of }) => setStatus(`Touch ${touch} of ${of}`),
});

const identity = await identities.createIdentity({
  provider: OrbitDBWebAuthnIdentityProviderFunction({
    webauthnCredential: restored.credential,
  }),
});
```

Options, all optional:

- `rpId` — relying party id; the current host by default.
- `timeout` — per touch, in ms; `120000`. Generous on purpose: an NFC key has to
  be found, held and read.
- `signingKeyType` — `'secp256k1'` by default, as the keystore wants it. Pass
  the same type the identity was created with.
- `onTouch({ touch, of })` — called before each ceremony, so an application can
  say which touch this is rather than leaving a person wondering why they are
  asked twice.
- `prfInput` — the PRF input of the first touch; `prfInputForRelyingParty(rpId)`
  by default. The one the credential was registered with (`createCredential`'s
  `prfInput`), returned as `prfInput` and on `credential`.

#### A relying party shared with another application

Two applications on different origins can use one relying party id: the host
of the rpId serves `/.well-known/webauthn` listing the other origin (WebAuthn
related origins; Chrome and Edge 128+, Safari 18+). The PRF input is then a
separate choice. Left to the default, both ask `prfInputForRelyingParty(rpId)`,
get the same PRF output, and derive their keys from one root secret. The
application that borrows the relying party passes an input of its own,
everywhere it asks, the same on every device:

```js
const prfInput = await prfInputForRelyingParty('app-b.example'); // its own host

const credential = await WebAuthnDIDProvider.createCredential({
  domain: 'app-a.example', // the shared relying party
  prfInput,
});
const restored = await restoreIdentityFromAuthenticator({
  rpId: 'app-a.example',
  prfInput,
});
const prf = await readPrfOutput(credential, { rpId: 'app-a.example' }); // the credential's input
```

The DID is the same in both applications – it is the passkey's public key –,
the PRF outputs and every key derived from them are not. This separates
applications that each keep to their own input. It is no boundary against code
on a listed origin: a browser binds the PRF input to no origin, so such code can
ask with the other application's input. Every origin listed for a relying party
is trusted with that relying party's passkeys.

Returns `{ did, publicKey: { x, y }, credentialId, rawCredentialId, signingKey,
prfOutput, prfInput, credential }`. `credential` is what
`OrbitDBWebAuthnIdentityProviderFunction({ webauthnCredential })` takes;
`credentialId` is base64url text and `rawCredentialId` the bytes (before 0.7.0,
`credentialId` was the bytes).

`prfOutput` is the PRF output the first touch returned, 32 bytes. It is the
root secret every key of this passkey is derived from: `signingKey` is one of
them, and an application's own keys are others. Derive what the application
needs with `deriveSubkey` or `deriveAesKey` (`./vault`), with the same `info`
it used on the device that registered, and then drop the bytes. Returning them
asks the authenticator nothing: they come from the first touch, which asked for
them anyway.

```js
import { deriveSubkey } from '@le-space/orbitdb-identity-provider-webauthn-did/vault';

const restored = await restoreIdentityFromAuthenticator();
const listKey = await deriveSubkey(restored.prfOutput, 'myapp/list-key/v1');

const identity = await identities.createIdentity({
  provider: OrbitDBWebAuthnIdentityProviderFunction({
    webauthnCredential: restored.credential,
    prfOutput: restored.prfOutput,
  }),
});
```

Handing `prfOutput` to the provider, or putting `signingKey` into the keystore
under the DID, before OrbitDB builds the identity spares one further touch: the
provider would otherwise read the PRF output a second time to derive the very
same key.

Throws rather than substituting anything:

- `WebAuthnIdentityError` (`WEBAUTHN_NOT_SUPPORTED`) where WebAuthn is absent,
  and when no credential is offered for this relying party.
- `PrfUnavailableError` when the authenticator cannot evaluate PRF. Nothing
  stands in for it: an identity derived from something else is a different
  identity that looks like success.

Since 0.6.0. Measured on hardware across two phones sharing one YubiKey, and
used in [the recovery example](https://github.com/NiKrause/orbitdb-storage-bridge/tree/main/examples/svelte/recovery);
the database half of the same problem is in
[orbitdb-storage-bridge](https://github.com/NiKrause/orbitdb-storage-bridge/blob/main/docs/RECOVERY-ON-A-SECOND-DEVICE.md).

### Passkey Steps

Before each passkey prompt, a word on what it is for, when an application asks for one. Every WebAuthn call in this package first awaits `beforePasskeyCeremony(purpose)`. Inside a plan, every prompt after the first goes to the registered handler. The first prompt comes from the click that started the action, so it is not announced. The handler resolves to let the prompt start (from its click, which Safari wants for each WebAuthn call) or throws to stop it.

```js
import {
  setPasskeyStepHandler,
  withPasskeySteps,
  PasskeyStepCancelled,
} from '@le-space/orbitdb-identity-provider-webauthn-did';

const stop = setPasskeyStepHandler(async ({ purpose, n, of, kind }) => {
  // show "prompt n of of", what `purpose` is for; resolve on Continue,
  // throw new PasskeyStepCancelled() on Cancel
});
await withPasskeySteps(3, () => createPasskeyAndIdentity());
```

#### `setPasskeyStepHandler(handler | null)`

Registers what runs before each announced prompt and returns a function that unregisters it, if it is still the one. A handler sees `{ purpose, n, of, kind }`: `of` is `null` when the plan gave no count, and `kind` is `'create'` or `'get'`.

#### `withPasskeySteps(of | { of, askFirst }, run)`

Runs `run` with its prompts numbered. `of` is how many the action takes, as the application counts them: a number that is too small makes the dialog say "4 of 3" and does nothing worse. `askFirst` announces the first prompt too, for an action that does not start from a click of its own. Plans do not nest: an inner plan numbers its own prompts and the outer one resumes afterwards.

#### `beforePasskeyCeremony(purpose, kind = 'get')`

What the package calls before each WebAuthn call. An application calls it around its own calls, so they are counted in the same plan. Call it outside any `try` that turns a failed ceremony into a fallback: a cancel has to reach the action, not be read as "this authenticator cannot".

#### `PASSKEY_PURPOSES`, `PasskeyStepCancelled`

The purposes are `create`, `signing-key` (the PRF output the signing key comes from), `identity` (the identity signature), `restore` and `restore-confirm` (the two touches of `restoreIdentityFromAuthenticator`), `keystore` (sealing or opening the keystore's key), `prf` (`readPrfOutput`, `extractPrfSeedFromCredential`), `metadata` (largeBlob metadata), `wallet` (the P-256 wallet's signatures) and `sign-entry` (varsig). `PasskeyStepCancelled` is what a cancel throws. It reaches the caller as it is, also through `sign()`, which wraps WebAuthn errors in its own.

#### `./elements`: `<passkey-step-dialog>`

```js
import { connectPasskeyStepDialog } from '@le-space/orbitdb-identity-provider-webauthn-did/elements';
const dialog = document.querySelector('passkey-step-dialog');
connectPasskeyStepDialog(dialog); // returns a function that disconnects it
dialog.strings = { de: { purposes: { prf: { title: '…', why: '…' } } } }; // optional
```

A framework-free handler: "Passkey prompt n of m", a title and a reason per purpose, a line that this is not a loop, **Continue** (focused) and **Cancel**. Escape counts as Cancel. The language is the element's `lang`, then the document's. English and German are built in (`PASSKEY_STEP_STRINGS`), and `strings` replaces any of them per language or adds a language. Its colours come from `--passkey-step-background`, `-color`, `-muted`, `-border`, `-accent`, `-on-accent`, `-radius` and `-backdrop`; the defaults follow `prefers-color-scheme`. `element.ask(step)` is the handler itself, for an application that wants to call it directly.

### PRF Keys and Vaults

Since 0.9.0. Applications that keep data under keys from the passkey used to
write their own HKDF over the PRF output, read it once per key, and had no way
for a second security key to open what the first one sealed. These functions
replace that: one read, any number of keys derived from it, and a vault any
registered authenticator opens.

#### `readPrfOutput(credential, options?)`

One assertion — one touch — returning the credential's PRF output, 32 bytes.
It always asks the same question: `options.prfInput`, else the input the
credential was registered with, else `prfInputForRelyingParty(rpId)`, which
every device computes alike. It never draws a random input, which would give
bytes that never come back.

- `rpId` — the current host by default.
- `prfInput` — overrides the credential's. Leave it out when the output also
  goes to the identity provider, which asks with the credential's.

It asks this credential only (`allowCredentials`), and checks that this
credential answered: another passkey of the same site would answer with its own
PRF output, and every key derived from it would quietly be the wrong one.

Throws `PrfUnavailableError` when the authenticator answers without a PRF
output, and `WebAuthnAuthenticationError` when another credential answers. A
refused prompt stays the browser's `NotAllowedError`, so "the user said no" and
"this authenticator has no PRF" can be told apart.

#### `deriveSubkey(prfOutput, info, { length = 32 })`

HKDF-SHA-256 with an empty salt, 1 to 8160 bytes. `info` is part of the data
format: the same output and `info` always give the same bytes, and a different
`info` gives unrelated ones. Name it after the application and the purpose, and
version it — `invoice/db-key/v1`; bumping the version rotates the key and makes
everything sealed under the old one unreadable.

The derivations Le-Space/belege, Le-Space/invoice and simple-todo's escrow01
wrote for themselves give the same bytes through it, and so does this
package's own signing key; `tests/prf-keys.test.js` holds vectors from each.

#### `deriveAesKey(prfOutput, info)`

The same derivation as a non-extractable AES-GCM-256 `CryptoKey`: it encrypts
and decrypts, and no script can read its bytes.

#### One touch for the data and the identity

Hand the output to the identity provider as `prfOutput`, and it derives the
OrbitDB signing key from it instead of asking the passkey again:

```js
const prfOutput = await readPrfOutput(credential);

const { payload } = await openVault(vault, {
  slotKey: await deriveAesKey(prfOutput, 'invoice/vault-slot/v1'),
  rawCredentialId: credential.rawCredentialId,
});

const identity = await identities.createIdentity({
  provider: OrbitDBWebAuthnIdentityProviderFunction({
    webauthnCredential: credential,
    prfOutput,
  }),
});
```

It is the same key the provider would have derived by asking itself, so a
device where nobody hands it over arrives at the same identity document. The
provider instance drops its reference once the key is in the keystore and
never alters the bytes; the options object passed to
`OrbitDBWebAuthnIdentityProviderFunction` still holds them for as long as the
application keeps it. `encryptKeystore` still asks on its own.

#### Vaults

A key derived from a passkey exists only where that passkey is. A second
security key has its own PRF secret, so it derives different keys and cannot
open what the first one sealed. A vault holds what must be the same for every
key — a database key, database names, a peer seed — sealed under a random
vault key, and gives each registered authenticator a slot: the vault key,
sealed under that authenticator's
`deriveAesKey(prfOutput, '<app>/vault-slot/v1')`. Any slot opens the vault.

- `createVault(payload, { slotKey, rawCredentialId })` → `{ vault, vaultKey }`.
  The creating authenticator's slot comes with it: a vault without one could
  never be opened.
- `openVault(vault, { slotKey, rawCredentialId })` → `{ payload, vaultKey }`.
- `addSlot(vault, vaultKey, { slotKey, rawCredentialId })` → a new record with
  the new authenticator's slot. It needs the vault open and the new key
  touched, so in practice both keys are at one computer.
- `removeSlot(vault, rawCredentialId)` → a new record without that slot. It
  needs no key: whoever may write the record may shorten it, so guard the
  record where it is stored.
- `replacePayload(vault, vaultKey, payload)` → a new record with a new
  payload, the same vault key and the same slots.
- `slotIdFor(rawCredentialId)` → the id a slot is filed under, the SHA-256 of
  the raw credential id; the id itself is never written into the record.

Each function returns a new record and leaves the one passed in unchanged. The
record is plain JSON with nothing secret in the clear (format version 1, in
`src/keystore/vault.js`), so it can be stored anywhere, replicated, and backed
up in public. Every ciphertext in it is bound to the vault's id, and every slot
also to its authenticator, so neither can be moved to another vault or
relabelled to another authenticator.

Refusals are `VaultError`, with `code`:

- `VAULT_MALFORMED` — not a version-1 vault
- `VAULT_NO_SLOT` — this authenticator has no slot
- `VAULT_LOCKED` — the key does not open it, or the record was altered
- `VAULT_SLOT_EXISTS` — the authenticator already has a slot
- `VAULT_LAST_SLOT` — the last slot cannot go

What a vault does not do:

- **Removing a slot revokes nothing already opened.** An authenticator that
  opened the vault has seen the vault key, and older copies of the record still
  carry its slot. Against a stolen key, make a new vault with a new key and move
  what the old one protected.
- **It cannot tell the current record from an earlier copy of itself.** Where a
  rollback matters, the place the record is stored has to say which is current.
  What it can tell, since 0.14.0, is which of two records is the later
  _renewal_: a vault that replaces another is version 2 and carries a
  `generation`, sealed into every slot, so each authenticator that stays vouches
  for it and a removed one — which knows the old vault key and nothing more —
  cannot raise it. `generationOf(vault)` reads it (0 for a vault made fresh,
  which stays version 1 and opens with earlier versions of this package; a
  renewed vault does not). No record can say that a later one exists somewhere
  it was not shown.
- **It does not make two keys one person.** Each authenticator keeps its own DID
  and signing key; who may write to a database is its access controller's
  decision.

`tests/vault-two-authenticators.test.js` runs this in Chromium with two virtual
authenticators, each with its own PRF secret as two YubiKeys have.

#### Keeping vaults: `createVaultKeeper({ storage, key, slotInfo })`

Since 0.12.0. Where an application keeps its vaults, and what every unlock
does with them. Le-Space/belege and Le-Space/invoice each wrote this for
themselves around the same vault; the keeper is that code once, with the
rules each of them had to learn:

```js
const keeper = createVaultKeeper({
  storage: localStorage, // anything with getItem and setItem
  key: 'myapp.vaults.v1',
  slotInfo: 'myapp/vault-slot/v1',
});

const prfOutput = await readPrfOutput(credential);
const opened = await keeper.open({
  prfOutput,
  rawCredentialId: credential.rawCredentialId,
  label: 'YubiKey 5C',
  create: () => rootPayload(crypto.getRandomValues(new Uint8Array(32))),
});
const root = rootOf(opened.payload);
const listKey = await deriveSubkey(root, 'myapp/list-key/v1');

// With the vault open, touch the second key and give it a slot of its own.
await keeper.addPasskey(opened, {
  prfOutput: secondPrfOutput,
  rawCredentialId,
  label,
});
```

- `open({ prfOutput, rawCredentialId, label?, create?, find? })` opens the
  vault this authenticator has a slot in. Without one it asks `find(kid)` for
  a record kept elsewhere — a backup, an index — and keeps it here once it has
  opened; without that it makes a new vault holding `create()`, with this
  authenticator's slot. It returns `{ record, payload, vaultKey, kid, created,
found, generation }`; keep that in memory while the vault is open, it holds the
  vault key.
- Pass `find` on every unlock where the vault may be kept elsewhere, not only
  on a restore path. A synced passkey on a new device otherwise makes a vault
  of its own, and from then on `open` finds that one here and never asks
  `find` again (Le-Space/belege#524).
- **After a renewal**, `find` is how the other devices learn of it. It is asked
  on every unlock — also when a vault is kept here — and may return one record
  or several. Of everything this authenticator's slot opens, the latest
  generation wins: a vault renewed elsewhere replaces the one kept here as soon
  as `find` shows it, and a copy from before a renewal is never taken in place
  of a later one. With a vault kept here, a `find` that fails does not stop the
  unlock; the error comes back as `findError`.
- **What that cannot do:** a device with nothing kept, shown only the vault from
  before a renewal, opens that vault — and seals what follows under a key the
  removed authenticator knows. So put the renewed record wherever `find` reads
  from straight away, and keep that place from being written by whoever holds
  the removed key. An application that knows the generation the vault has
  reached, from something it trusts (a pointer the owner's identity signed, for
  one), passes `minGeneration`: anything earlier is refused with
  `VAULT_SUPERSEDED`, before it is kept here and without a new vault being made
  instead.
- An authenticator removed here is refused (`VAULT_SLOT_REMOVED`), never given
  a new vault: for an application whose books existed before the vault, that
  would be a stale copy that looks like the real books.
- `addPasskey(opened, { prfOutput, rawCredentialId, label? })` gives one more
  authenticator a slot. One key opens one vault per store: a key that already
  opens another vault here is refused (`VAULT_SLOT_EXISTS`).
- `removePasskey(opened, kid)` takes a slot out by its id, so a key that is not
  at hand can go too. It revokes nothing already opened.
- `renew(opened, { answers, removed?, payload? })` makes a new vault key and
  vault id, with a slot for every authenticator that stays. Every one of them
  answers with its PRF output, checked against its slot, so none is left out
  by mistake; the ones in `removed` are taken out. A new `payload` replaces
  keys a removed authenticator must not know. The new vault is one generation
  on from the old. It protects what is sealed from then on **on devices that
  have it**: see `find` above for the ones that do not yet.
- `replacePayload(opened, payload)`, `status(rawCredentialId)` (is there a
  vault here for this key, without asking it?) and `records()`.

The store holds a JSON array under `key`, one record per vault:
`{ vault, slots: [{ kid, label, credentialId, addedAt }], removed: [kid] }`.
`slots` names in public which authenticator each slot belongs to; `removed`
remembers the keys taken out here; fields the keeper does not know are kept.
It is the format Belege has kept since Le-Space/belege#406, and
`tests/vault-keeper.test.js` opens a record Belege's own code wrote. An
unreadable store is refused (`VAULT_STORE_UNREADABLE`) and never overwritten:
it may hold the only copy of a vault. The keeper holds no secret, and two pages
writing one store at once means the last write wins.

`rootPayload(root)` and `rootOf(payload)` write and read the simplest payload,
`{"version":1,"root":"<hex>"}`: one 32-byte root, every other key derived from
it with `deriveSubkey(root, info)`, so the vault never changes when the
application needs one more key. Belege's vaults hold exactly that.

More refusals from the keeper, as `VaultError` codes: `VAULT_STORE_UNREADABLE`,
`VAULT_SLOT_REMOVED`, `VAULT_SLOT_IN_USE` — the authenticator that opened
the vault cannot remove itself, or be left out of a renewal — and
`VAULT_SUPERSEDED`, when nothing at hand reaches `minGeneration`.

#### An identity that is nobody's passkey: `createSecretSigner(secret, { info })`

Since 0.10.0. A database whose access controller is rooted at one passkey's
identity belongs to that passkey for good: OrbitDB fixes who may grant write
access when a database is created, and a second security key is a second
identity. Give the database an identity of its own instead, and let every key
act as it: keep a random secret in the vault, and turn it into a signer.

```js
// `secret`: 32 random bytes the application keeps in its vault's payload,
// so that any slot — any of the owner's keys — gets them back.
const books = await createSecretSigner(secret, {
  info: 'invoice/books-identity/v1',
});

const keystore = await createSessionKeystore({ signer: books });
const identities = await Identities({ ipfs, keystore });
const identity = await identities.createIdentity({
  provider: OrbitDBWebAuthnIdentityProviderFunction({ signer: books }),
});
const orbitdb = await createOrbitDB({ ipfs, identities, identity });
const db = await orbitdb.open('books', {
  AccessController: OrbitDBAccessController({ write: [books.did] }),
});
```

- The key is Ed25519, derived with HKDF-SHA-256 from at least 32 bytes of
  secret under `info`, and the DID is its `did:key`. The same secret and
  `info` give the same key, DID and identity document on every device and
  through every slot; another `info` gives another identity. Version `info`.
- What comes back is `{ did, type: 'Ed25519', publicKey, sign(data) }`, the
  shape the `signer` option takes. The private key stays inside `sign`.
- With `signer`, `OrbitDBWebAuthnIdentityProviderFunction` needs no
  `webauthnCredential`: no passkey stands behind this identity, and nothing
  asks one. Peers verify it as any signer identity — the DID's key is the
  identity's public key.
- People who should write without holding the secret are granted access under
  their own identities (`db.access.grant('write', did)`), which can be revoked.
  The secret's identity, as the root, cannot; against a stolen key, make a new
  vault with a new secret and move the data.

`tests/secret-signer.test.js` writes through two keys as the same root and has
an identity from another secret refused.

### largeBlob Metadata Helpers

These helpers encode and recover identity metadata used by the demo recovery
flows.

- `createDidLargeBlobPayload(credentialInfo)`
- `parseDidLargeBlobPayload(payload)`
- `createVarsigLargeBlobPayload(credentialInfo)`
- `parseVarsigLargeBlobPayload(payload)`
- `readLargeBlobMetadata(options)`
- `writeLargeBlobMetadata(credentialId, payload, options)`

Discoverable passkeys can identify a credential later, but WebAuthn assertions
do not reliably return the public key after registration. Persisted metadata was
therefore the only way to reconstruct an identity until 0.6.0; since then
`restoreIdentityFromAuthenticator()` does it from two signatures instead, and a
stored copy only spares the touches. `largeBlob` is the less dependable place to
keep one: Android Chrome writes the blob and does not return it on read, while
desktop Chrome reads it
([#48](https://github.com/Le-Space/orbitdb-identity-provider-webauthn-did/issues/48)).

### Credential Storage Helpers

Legacy storage helpers:

- `storeWebAuthnCredential(credential, key?)`
- `loadWebAuthnCredential(key?)`
- `clearWebAuthnCredential(key?)`

Safer storage helpers:

- `storeWebAuthnCredentialSafe(credential, key?)`
- `loadWebAuthnCredentialSafe(key?)`
- `clearWebAuthnCredentialSafe(key?)`
- `extractPrfSeedFromCredential(credential, options?)` →
  `{ seed, source: 'prf' }`, or `{ seed: null, source: 'none' }` without PRF.
  Without a `prfInput` — in `options` or on the credential — it asks a random
  question, so the seed never comes back and nothing derived from it survives
  the page; it says so on the console. Prefer `readPrfOutput`.

### Keystore Encryption Helpers

These helpers are exported from the root package and from the dedicated
`./keystore` subpath:

```js
import {
  generateSecretKey,
  encryptWithAESGCM,
  OrbitDBWebAuthnIdentityProviderFunction,
} from '@le-space/orbitdb-identity-provider-webauthn-did/keystore';
```

- `generateSecretKey()`
- `encryptWithAESGCM(data, sk)`
- `decryptWithAESGCM(ciphertext, sk, iv)`
- `addLargeBlobToCredentialOptions(credentialOptions, sk)`
- `addPRFToCredentialOptions(credentialOptions, prfInput?)`
- `retrieveSKFromLargeBlob(credentialId, rpId)`
- `addHmacSecretToCredentialOptions(credentialOptions)`
- `wrapSKWithHmacSecret(credentialId, sk, rpId)`
- `wrapSKWithPRF(credentialId, sk, rpId, prfInput?)`
- `unwrapSKWithHmacSecret(credentialId, wrappedSK, wrappingIV, salt, rpId)`
- `unwrapSKWithPRF(credentialId, wrappedSK, wrappingIV, salt, rpId)`
- `storeEncryptedKeystore(data, credentialId)`
- `loadEncryptedKeystore(credentialId)`
- `clearEncryptedKeystore(credentialId)`
- `checkExtensionSupport()`

Example:

```js
const sk = generateSecretKey();
const encrypted = await encryptWithAESGCM(
  new TextEncoder().encode('secret'),
  sk
);
const plaintext = await decryptWithAESGCM(
  encrypted.ciphertext,
  sk,
  encrypted.iv
);
```

### Varsig Provider

Varsig is the preferred high-security signing path. Each write can be signed by
a WebAuthn assertion, so private key material remains in the authenticator.

Key exports:

- `WebAuthnVarsigProvider`
- `createWebAuthnVarsigIdentity(options)`
- `createWebAuthnVarsigIdentities(identity, domainLabels?, storage?, fallbackIdentities?)`
  — synchronous
- `encodeIdentityValue(value)` — resolves to `{ hash, bytes }`
- `decodeVarsigIdentityFromBytes(bytes, domainLabels?)`
- `verifyVarsigIdentity(identity, domainLabels?)`
- `createIpfsIdentityStorage(ipfs)`
- `wrapWithVarsigVerification(defaultIdentities, ipfs?, domainLabels?)`
- `DEFAULT_DOMAIN_LABELS`
- `storeWebAuthnVarsigCredential(credential, key?)`
- `loadWebAuthnVarsigCredential(key?)`
- `clearWebAuthnVarsigCredential(key?)`
- `isUnsupportedVarsigEnvelopeError(error)`

Example:

```js
const credential = await WebAuthnVarsigProvider.createCredential({
  userId: 'alice@example.com',
  displayName: 'Alice',
});

const identity = await createWebAuthnVarsigIdentity({ credential });
```

`WebAuthnVarsigProvider.createCredential(options)` takes `userId`,
`displayName`, `domain`, `discoverableCredentials`, `forceP256` (offer only
P-256), and `authenticatorType` / `authenticatorAttachment` as
`WebAuthnDIDProvider.createCredential` does. Before 0.10.0 it dropped the
choice of authenticator the same way and offered every kind.

It always requires user verification, whatever the options say. A varsig
signature without the UV flag is refused, when it is made and when it is
verified, so a credential registered without user verification could never
sign.

## Standalone Export

Use the standalone export when you want WebAuthn signing and worker-keystore
features without OrbitDB identity provider wiring.

```js
import {
  createWebAuthnSigner,
  createWorkerKeystoreClient,
} from '@le-space/orbitdb-identity-provider-webauthn-did/standalone';
```

### WebAuthn Signers

- `StandaloneWebAuthnVarsigSigner`
- `WebAuthnEd25519Signer`
- `WebAuthnP256Signer`
- `createWebAuthnSigner(options?)`
- `createWebAuthnEd25519Signer(options?)`
- `createWebAuthnP256Signer(options?)`
- `createWebAuthnEd25519Credential(userId, displayName, options?)`
- `checkEd25519Support()`

The `create…Signer` functions register as
`WebAuthnVarsigProvider.createCredential` does and take its options;
`createWebAuthnEd25519Credential` passes on `options.authenticatorType` alone,
and rejects when the registration fails — it never resolved to `null`, though
its JSDoc and types said so.

```js
const signer = await createWebAuthnSigner({
  userId: 'alice@example.com',
  displayName: 'Alice',
});

const signature = await signer.sign(new Uint8Array([1, 2, 3]));
const ok = await signer.verify(signature, new Uint8Array([1, 2, 3]));
```

#### `signer.toUcantoSigner(options?)`

Returns a UCAN signer-compatible surface.

```js
const ucanSigner = signer.toUcantoSigner({
  domainLabel: 'ucan-webauthn-v1:',
});
```

### Hardware Signer Service

- `WebAuthnHardwareSignerService`
- `getStoredWebAuthnHardwareSignerInfo(key?)`

### Credential-safe Helpers

- `storeWebAuthnCredentialSafe(credential, key?)`
- `loadWebAuthnCredentialSafe(key?)`
- `clearWebAuthnCredentialSafe(key?)`
- `extractPrfSeedFromCredential(credential, options?)` — see
  [Credential Storage Helpers](#credential-storage-helpers)

### PRF Keys and Vaults (standalone)

The same functions as the root export, without OrbitDB: `readPrfOutput`,
`deriveSubkey`, `deriveAesKey`, `createVault`, `openVault`, `addSlot`,
`removeSlot`, `replacePayload`, `slotIdFor`, `createVaultKeeper`,
`rootPayload`, `rootOf`, `createSecretSigner`, `PrfUnavailableError` and
`VaultError`. See [PRF Keys and Vaults](#prf-keys-and-vaults).

### P-256 Wallet Primitives

For smart accounts that verify P-256 WebAuthn signatures (for example Calibur
with webauthn-sol). See the README section "Passkeys for smart accounts".

- `getP256CredentialDescriptor(credential)` →
  `{ credentialId, rawCredentialId, x, y, rpId, userVerification: 'required' }`
  or `null` (RS256, Ed25519, placeholder or unreadable key). `x` and `y` are
  32-byte big-endian `Uint8Array`s.
- `signP256Challenge(descriptor, challenge)` → `Promise` of
  `{ authenticatorData, clientDataJSON, challengeIndex, typeIndex, r, s }`.
  `challenge` must be exactly 32 bytes. `allowCredentials` is pinned to the
  descriptor, user verification is required, an assertion from another
  credential is refused. `r` and `s` are 32 bytes with `s` low; the indices
  are UTF-8 byte offsets in `clientDataJSON`.

### Worker Keystore Client

- `createWorkerKeystoreClient(options?)`
- `createWorkerSigner(client, { did, publicKey })` — the result of
  `client.deriveSigner(prfSeed)` as a signer for
  `createSessionKeystore({ signer })` and the provider's `signer` option;
  `sign` runs in the worker
- `isWorkerKeystoreAvailable()`
- `createEd25519DidFromPublicKey(publicKeyBytes)`
- `getDefaultWorkerKeystoreClient(options?)`
- `resetDefaultWorkerKeystoreClient()`
- `initEd25519KeystoreWithPrfSeed(prfSeed, options?)`
- `generateWorkerEd25519DID(options?)`
- `loadWorkerEd25519Archive(archive, options?)`
- `keystoreEncrypt(plaintext, options?)`
- `keystoreDecrypt(ciphertext, iv, options?)`
- `keystoreSign(data, options?)`
- `keystoreVerify(data, signature, options?)`
- `encryptArchive(archive, options?)`
- `decryptArchive(ciphertext, iv, options?)`

Example:

```js
const client = createWorkerKeystoreClient();
await client.initWithPrfSeed(prfSeed);

const { did, publicKey, archive } = await client.generateEd25519Identity();
const signature = await client.sign(new TextEncoder().encode('entry'));
```

## Vault Export

Since 0.12.0. The passkey vault on its own, for an application that keeps its
data outside OrbitDB: `readPrfOutput`, `deriveSubkey`, `deriveAesKey`,
`createVault`, `openVault`, `addSlot`, `removeSlot`, `replacePayload`,
`slotIdFor`, `createVaultKeeper`, `rootPayload`, `rootOf`,
`PrfUnavailableError` and `VaultError`. Its import graph holds no package at
all — WebCrypto and `navigator.credentials` are all it needs, and
`tests/vault-entry.test.js` keeps it that way. `createSecretSigner` is not in
it: it needs `@libp2p/crypto`.

```js
import {
  createVaultKeeper,
  readPrfOutput,
  rootPayload,
} from '@le-space/orbitdb-identity-provider-webauthn-did/vault';
```

## Vault Hand-over Export

Since 0.16.0. Handing a secret to another person or device — a list key, a
vault key — sealed so that only they open it, and so that a quantum computer
later does not open it either (#113). Applications used to build this
themselves with X25519; a quantum computer opens such a hand-over afterwards,
from copies kept today.

```js
import {
  deriveAgreementKey,
  sealFor,
  openSealed,
} from '@le-space/orbitdb-identity-provider-webauthn-did/vault/handover';

// The reader, once: publish the public half where senders look for it.
const mine = await deriveAgreementKey(prfOutput, 'myapp/list-key-agreement/v2');
publish(mine.publicKey); // 1216 bytes

// A sender.
const where = {
  label: 'myapp/list-key',
  slot: `${listAddress}/epoch:${epoch}`,
};
const envelope = await sealFor(listKey, theirPublicKey, where);

// The reader, on any device with the same passkey.
const listKey = await openSealed(envelope, mine, where);
```

- `deriveAgreementKey(prfOutput, info)` → `{ publicKey, privateKey }`. The
  same PRF output and `info` give the same key on every device; nothing is
  stored. Give it an `info` of its own, never the one an X25519 key was
  derived under. `privateKey` is for `openSealed` only.
- `sealFor(bytes, recipientPublicKey, { label, slot })` → an envelope, plain
  JSON with nothing secret in it. `label` says what the bytes are for, `slot`
  where this copy lives.
- `openSealed(envelope, ownKey, { label, slot })` → the bytes. An envelope
  opens only for its reader, under its label, in its slot: a copy moved to
  another slot or presented as something else does not open.

The construction is HPKE (RFC 9180), base mode, with X-Wing as its KEM
(draft-connolly-cfrg-xwing-kem, KEM id `0x647a`: ML-KEM-768 and X25519, so an
attacker has to break both), HKDF-SHA256 and AES-256-GCM. The label is HPKE's
`info` (prefixed `@le-space/handover:v2:`), the slot its associated data.
`deriveAgreementKey` is HPKE's `DeriveKeyPair` for X-Wing over
`deriveSubkey(prfOutput, info)`.

```json
{
  "v": 2,
  "kem": "x-wing",
  "enc": "<1120 bytes, base64url>",
  "ct": "<base64url>"
}
```

Refusals are `VaultError`s: `HANDOVER_UNSUPPORTED` for any other `v` or `kem`
— version 1, an application's own X25519 envelope, included: there is no way
back to it — `HANDOVER_MALFORMED` for anything that is not an envelope,
`HANDOVER_LOCKED` when it does not open, and `HANDOVER_KEY_INVALID` when
`sealFor` is given a public key X-Wing refuses. Input of the wrong type is a
`TypeError`.

What it does not do:

- **The private key is in JavaScript memory** while it is derived and while
  an envelope opens. X-Wing runs in JavaScript (`mlkem`, and `@hpke/common`'s
  X25519); only HKDF and AES-GCM run through WebCrypto.
- **What was handed over with X25519 alone stays exposed**, wherever a copy of
  it is kept. Nothing here re-seals old envelopes; a list's old epochs stay
  what they were.
- Signatures are untouched: the passkey's P-256, the identity's, a wallet's.
- Who holds a copy of what stays as visible as it was.

An entry of its own: this is the one place the vault needs packages —
`@hpke/core` and `@hpke/hybridkem-x-wing`, pinned exactly — so an application
that only keeps a vault does not load them. The main and standalone entries do
not re-export it. `tests/vault-handover.test.js` checks X-Wing against the
draft's published test vectors and keeps one envelope sealed when the format
was set opening.

## Verification Export

```js
import {
  verifyDatabaseUpdate,
  verifyIdentityStorage,
  verifyDataEntries,
  isValidWebAuthnDID,
} from '@le-space/orbitdb-identity-provider-webauthn-did/verification';
```

### Helpers

- `verifyDatabaseUpdate(database, identityHash, expectedWebAuthnDID)`
- `verifyIdentityStorage(identities, identity, timeoutMs?)`
- `verifyDataEntries(database, dataEntries, expectedWebAuthnDID, options?)`
- `isValidWebAuthnDID(did)`
- `extractWebAuthnDIDSuffix(did)`
- `compareWebAuthnDIDs(did1, did2)`
- `createVerificationResult(success, details?)`

These helpers are pragmatic application-level checks for demos and integration
tests. They are not a replacement for protocol-level signature verification.

## TypeScript

The package publishes declaration files:

- `types/index.d.ts`
- `types/keystore.d.ts`
- `types/standalone.d.ts`
- `types/vault.d.ts`
- `types/vault-handover.d.ts`
- `types/verification.d.ts`

They are connected through `package.json` `exports.types`, so TypeScript
consumers can import from the public package paths directly.
