/**
 * Two security keys, one vault — in Chromium, with the authenticator's real
 * PRF answering.
 *
 * Each key is its own virtual authenticator with its own PRF secret, as two
 * YubiKeys are. A credential copied from one virtual authenticator into
 * another would not do: it keeps its id but loses that secret, so it stands
 * for neither one key nor two.
 *
 * One page per key. Chromium's virtual authenticators belong to a page, and on
 * one page every registration would race all of them. The vault record is
 * plain JSON and travels between the pages as it would through a database.
 * The vault key crosses once, from A to B, standing for the moment both keys
 * are at one computer: the vault opened with A, then B touched.
 *
 * Twice: with passkeys of the device itself, and with roaming keys on the USB
 * transport registered as `authenticatorType: 'cross-platform'` — two YubiKeys
 * as near as a virtual authenticator comes.
 */
import { test, expect } from '@playwright/test';
import {
  addVirtualAuthenticator,
  requireChromium,
} from './helpers/virtual-authenticator.js';
import { loadLibrary } from './helpers/library-in-page.js';

const SLOT_INFO = 'vault-test/vault-slot/v1';

const KINDS = [
  { name: 'two passkeys of the device', transport: 'internal' },
  {
    name: 'two security keys',
    transport: 'usb',
    authenticatorType: 'cross-platform',
  },
];

/** A page holding one key of this kind, with the library loaded. */
async function securityKey(context, kind) {
  const page = await context.newPage();
  await addVirtualAuthenticator(page, { transport: kind.transport });
  await loadLibrary(page);
  return page;
}

/**
 * Register the key's credential and keep it on the page, as an application
 * keeps it in storage. Returns the credential's DID.
 */
function register(page, displayName, kind) {
  return page.evaluate(
    async ({ displayName, authenticatorType }) => {
      const { WebAuthnDIDProvider } = window.WebAuthnModule;
      window.credential = await WebAuthnDIDProvider.createCredential({
        userId: 'owner',
        displayName,
        authenticatorType,
      });
      return WebAuthnDIDProvider.createDID(window.credential);
    },
    { displayName, authenticatorType: kind.authenticatorType }
  );
}

/**
 * Unlock: touch the key once, open the vault through its slot, and create the
 * OrbitDB identity from the same answer. Counts the touches.
 */
function unlock(page, vault, slotInfo) {
  return page.evaluate(
    async ({ vault, slotInfo }) => {
      const M = window.WebAuthnModule;
      const credentials = navigator.credentials;
      const get = credentials.get.bind(credentials);
      let touches = 0;
      credentials.get = (...args) => {
        touches += 1;
        return get(...args);
      };
      try {
        const prfOutput = await M.readPrfOutput(window.credential);
        let payload;
        try {
          ({ payload } = await M.openVault(vault, {
            slotKey: await M.deriveAesKey(prfOutput, slotInfo),
            rawCredentialId: window.credential.rawCredentialId,
          }));
        } catch (error) {
          return { refused: error.code ?? error.name, touches };
        }

        const keys = new Map();
        const provider = new M.OrbitDBWebAuthnIdentityProvider({
          webauthnCredential: window.credential,
          keystore: {
            getKey: async (id) => keys.get(id),
            addKey: async (id, { privateKey }) => keys.set(id, { privateKey }),
          },
          prfOutput,
        });
        const did = await provider.getId();
        return {
          payload: new TextDecoder().decode(payload),
          did,
          signingKey: keys.has(did),
          touches,
        };
      } finally {
        delete credentials.get;
      }
    },
    { vault, slotInfo }
  );
}

test.describe('a vault two keys open', () => {
  test.beforeEach(({ browserName }) => {
    requireChromium(test, browserName);
  });

  for (const kind of KINDS) {
    test(`${kind.name}: A creates it, B is added, a stranger is refused, and unlocking is one touch`, async ({
      context,
    }) => {
      test.setTimeout(120000);
      const keyA = await securityKey(context, kind);
      const keyB = await securityKey(context, kind);
      const stranger = await securityKey(context, kind);

      const didA = await register(keyA, 'Key A', kind);
      const didB = await register(keyB, 'Key B', kind);
      await register(stranger, 'Not ours', kind);
      // Two keys, two passkeys, two DIDs: what they share is the vault.
      expect(didB).not.toBe(didA);

      // Key A makes the vault: a random database key in it, A's slot on it.
      const made = await keyA.evaluate(async (slotInfo) => {
        const M = window.WebAuthnModule;
        const prfOutput = await M.readPrfOutput(window.credential);
        const secret = Array.from(crypto.getRandomValues(new Uint8Array(32)))
          .map((byte) => byte.toString(16).padStart(2, '0'))
          .join('');
        const { vault, vaultKey } = await M.createVault(
          new TextEncoder().encode(JSON.stringify({ dbKey: secret })),
          {
            slotKey: await M.deriveAesKey(prfOutput, slotInfo),
            rawCredentialId: window.credential.rawCredentialId,
          }
        );
        return { vault, vaultKey: Array.from(vaultKey), secret };
      }, SLOT_INFO);
      expect(made.vault.slots).toHaveLength(1);

      // With the vault open from A, key B is touched and gets its own slot.
      const withB = await keyB.evaluate(
        async ({ vault, vaultKey, slotInfo }) => {
          const M = window.WebAuthnModule;
          const prfOutput = await M.readPrfOutput(window.credential);
          return M.addSlot(vault, Uint8Array.from(vaultKey), {
            slotKey: await M.deriveAesKey(prfOutput, slotInfo),
            rawCredentialId: window.credential.rawCredentialId,
          });
        },
        { ...made, slotInfo: SLOT_INFO }
      );
      expect(withB.slots).toHaveLength(2);
      expect(JSON.stringify(withB)).not.toContain(made.secret);

      // Later, anywhere: each key opens it alone, with one touch, and gets its
      // own signing identity from that same touch.
      const expected = JSON.stringify({ dbKey: made.secret });
      const openedByB = await unlock(keyB, withB, SLOT_INFO);
      expect(openedByB).toEqual({
        payload: expected,
        did: didB,
        signingKey: true,
        touches: 1,
      });
      const openedByA = await unlock(keyA, withB, SLOT_INFO);
      expect(openedByA).toEqual({
        payload: expected,
        did: didA,
        signingKey: true,
        touches: 1,
      });

      // A key that was never added has no slot.
      expect(await unlock(stranger, withB, SLOT_INFO)).toEqual({
        refused: 'VAULT_NO_SLOT',
        touches: 1,
      });
      // Nor does a registered key under another application's slot info.
      expect(await unlock(keyB, withB, 'other-app/vault-slot/v1')).toEqual({
        refused: 'VAULT_LOCKED',
        touches: 1,
      });

      // A is lost: its slot goes, and B still opens what A made.
      const withoutA = await keyB.evaluate(
        async ({ vault, rawCredentialId }) =>
          window.WebAuthnModule.removeSlot(
            vault,
            Uint8Array.from(rawCredentialId)
          ),
        {
          vault: withB,
          rawCredentialId: await keyA.evaluate(() =>
            Array.from(window.credential.rawCredentialId)
          ),
        }
      );
      expect(await unlock(keyA, withoutA, SLOT_INFO)).toEqual({
        refused: 'VAULT_NO_SLOT',
        touches: 1,
      });
      expect((await unlock(keyB, withoutA, SLOT_INFO)).payload).toBe(expected);
    });
  }
});

/**
 * The same, through the vault keeper, as an application uses it: the pages of
 * one browser context share one origin's localStorage, so this is one browser
 * with two security keys plugged in one after the other. What crosses between
 * the pages by hand is only the open vault — record, payload, vault key —
 * standing for "A has opened it, B is touched now".
 */
test.describe('the vault keeper with two security keys', () => {
  test.beforeEach(({ browserName }) => {
    requireChromium(test, browserName);
  });

  const KEEPER = { key: 'keeper-test.vaults.v1', slotInfo: SLOT_INFO };
  const kind = KINDS[1];

  /** Touch the key once and open (or make) the vault. Counts the touches. */
  function openWithKeeper(page, { label, create }) {
    return page.evaluate(
      async ({ keeperOptions, label, create }) => {
        const M = window.WebAuthnModule;
        const credentials = navigator.credentials;
        const get = credentials.get.bind(credentials);
        let touches = 0;
        credentials.get = (...args) => {
          touches += 1;
          return get(...args);
        };
        try {
          const keeper = M.createVaultKeeper({
            storage: localStorage,
            ...keeperOptions,
          });
          const prfOutput = await M.readPrfOutput(window.credential);
          let opened;
          try {
            opened = await keeper.open({
              prfOutput,
              rawCredentialId: window.credential.rawCredentialId,
              label,
              ...(create
                ? {
                    create: () =>
                      M.rootPayload(crypto.getRandomValues(new Uint8Array(32))),
                  }
                : {}),
            });
          } catch (error) {
            return { refused: error.code ?? error.name, touches };
          }
          const hex = (bytes) =>
            Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
          return {
            created: opened.created,
            root: hex(M.rootOf(opened.payload)),
            kid: opened.kid,
            labels: opened.record.slots.map((slot) => slot.label),
            open: {
              record: opened.record,
              payload: Array.from(opened.payload),
              vaultKey: Array.from(opened.vaultKey),
              kid: opened.kid,
            },
            touches,
          };
        } finally {
          delete credentials.get;
        }
      },
      { keeperOptions: KEEPER, label, create }
    );
  }

  test('A makes the books, B is added and opens them alone, a stranger and a removed key are refused', async ({
    context,
  }) => {
    test.setTimeout(120000);
    const keyA = await securityKey(context, kind);
    const keyB = await securityKey(context, kind);
    const stranger = await securityKey(context, kind);
    await register(keyA, 'Key A', kind);
    await register(keyB, 'Key B', kind);
    await register(stranger, 'Not ours', kind);

    // First unlock with A: a new vault, a random root in it, one touch.
    const byA = await openWithKeeper(keyA, { label: 'Key A', create: true });
    expect(byA).toMatchObject({ created: true, labels: ['Key A'], touches: 1 });

    // With the vault open from A, B is touched and gets its own slot.
    const labels = await keyB.evaluate(
      async ({ keeperOptions, open }) => {
        const M = window.WebAuthnModule;
        const keeper = M.createVaultKeeper({
          storage: localStorage,
          ...keeperOptions,
        });
        const opened = await keeper.addPasskey(
          {
            ...open,
            payload: Uint8Array.from(open.payload),
            vaultKey: Uint8Array.from(open.vaultKey),
          },
          {
            prfOutput: await M.readPrfOutput(window.credential),
            rawCredentialId: window.credential.rawCredentialId,
            label: 'Key B',
          }
        );
        return opened.record.slots.map((slot) => slot.label);
      },
      { keeperOptions: KEEPER, open: byA.open }
    );
    expect(labels).toEqual(['Key A', 'Key B']);

    // Later: B alone opens the same books, with one touch, and makes none.
    const byB = await openWithKeeper(keyB, { label: 'Key B', create: true });
    expect(byB).toMatchObject({ created: false, root: byA.root, touches: 1 });

    // A key that was never added finds nothing to open.
    expect(await openWithKeeper(stranger, { create: false })).toEqual({
      refused: 'VAULT_NO_SLOT',
      touches: 1,
    });

    // A takes B out; B is refused from then on, and gets no new books.
    const againA = await openWithKeeper(keyA, { create: false });
    await keyA.evaluate(
      async ({ keeperOptions, open, kid }) => {
        const M = window.WebAuthnModule;
        const keeper = M.createVaultKeeper({
          storage: localStorage,
          ...keeperOptions,
        });
        await keeper.removePasskey(
          {
            ...open,
            payload: Uint8Array.from(open.payload),
            vaultKey: Uint8Array.from(open.vaultKey),
          },
          kid
        );
      },
      { keeperOptions: KEEPER, open: againA.open, kid: byB.kid }
    );
    expect(await openWithKeeper(keyB, { create: true })).toEqual({
      refused: 'VAULT_SLOT_REMOVED',
      touches: 1,
    });
    expect((await openWithKeeper(keyA, { create: false })).root).toBe(byA.root);
  });
});

/**
 * A key handed from one passkey to another (#113): HPKE with X-Wing, in
 * Chromium, from each authenticator's real PRF answer. B derives its agreement
 * key and publishes the public half; A seals a list key to it; B opens it with
 * a later touch, and nobody else does.
 *
 * The hand-over is its own entry (`./vault/handover`), loaded beside the
 * library. The first time Vite meets hpke-js's packages it may reload the
 * page to pre-bundle them; then the page is made again.
 */
test.describe('a key handed from one passkey to another', () => {
  test.beforeEach(({ browserName }) => {
    requireChromium(test, browserName);
  });

  const HANDOVER_URL = `/@fs${process.cwd().replace(/\\/g, '/')}/src/vault/handover.js`;
  const INFO = 'handover-test/list-key-agreement/v2';
  const WHERE = {
    label: 'handover-test/list-key',
    slot: 'list:zdpuTest/epoch:0',
  };
  const kind = KINDS[0];

  /** A key whose page has the library and the hand-over entry loaded. */
  async function handoverKey(context) {
    for (let attempt = 1; attempt <= 3; attempt++) {
      const page = await securityKey(context, kind);
      const loaded = await page
        .evaluate(async (url) => {
          window.Handover = await import(url);
          return Boolean(window.WebAuthnModule);
        }, HANDOVER_URL)
        .catch((error) => {
          if (String(error).includes('Execution context was destroyed')) {
            return false;
          }
          throw error;
        });
      if (loaded) return page;
      await page.close();
    }
    throw new Error('The hand-over entry did not load');
  }

  /** Touch the key and derive its agreement key; the public half. */
  function publicKeyOf(page) {
    return page.evaluate(async (info) => {
      const prfOutput = await window.WebAuthnModule.readPrfOutput(
        window.credential
      );
      const { publicKey } = await window.Handover.deriveAgreementKey(
        prfOutput,
        info
      );
      return Array.from(publicKey);
    }, INFO);
  }

  /** Touch the key, derive its agreement key again, open the envelope. */
  function openAs(page, envelope, where) {
    return page.evaluate(
      async ({ envelope, where, info }) => {
        const H = window.Handover;
        const prfOutput = await window.WebAuthnModule.readPrfOutput(
          window.credential
        );
        try {
          const bytes = await H.openSealed(
            envelope,
            await H.deriveAgreementKey(prfOutput, info),
            where
          );
          return {
            opened: Array.from(bytes, (b) =>
              b.toString(16).padStart(2, '0')
            ).join(''),
          };
        } catch (error) {
          return { refused: error.code ?? error.name };
        }
      },
      { envelope, where, info: INFO }
    );
  }

  test('A seals a list key to B; B opens it with a later touch, A and a stranger cannot', async ({
    context,
  }) => {
    test.setTimeout(120000);
    const keyA = await handoverKey(context);
    const keyB = await handoverKey(context);
    const stranger = await handoverKey(context);
    await register(keyA, 'Key A', kind);
    await register(keyB, 'Key B', kind);
    await register(stranger, 'Not ours', kind);

    // B publishes its public key; another touch derives the same one.
    const publicB = await publicKeyOf(keyB);
    expect(publicB).toHaveLength(1216);
    expect(await publicKeyOf(keyB)).toEqual(publicB);

    // A seals a fresh list key to it. The envelope is plain JSON.
    const { envelope, secret } = await keyA.evaluate(
      async ({ publicB, where }) => {
        const listKey = crypto.getRandomValues(new Uint8Array(32));
        const envelope = await window.Handover.sealFor(
          listKey,
          Uint8Array.from(publicB),
          where
        );
        return {
          envelope,
          secret: Array.from(listKey, (b) =>
            b.toString(16).padStart(2, '0')
          ).join(''),
        };
      },
      { publicB, where: WHERE }
    );
    expect(envelope).toMatchObject({ v: 2, kem: 'x-wing' });
    expect(JSON.stringify(envelope)).not.toContain(secret);

    expect(await openAs(keyB, envelope, WHERE)).toEqual({ opened: secret });
    expect(await openAs(keyA, envelope, WHERE)).toEqual({
      refused: 'HANDOVER_LOCKED',
    });
    expect(await openAs(stranger, envelope, WHERE)).toEqual({
      refused: 'HANDOVER_LOCKED',
    });
    expect(
      await openAs(keyB, envelope, { ...WHERE, slot: 'list:zdpuTest/epoch:1' })
    ).toEqual({ refused: 'HANDOVER_LOCKED' });
  });
});
