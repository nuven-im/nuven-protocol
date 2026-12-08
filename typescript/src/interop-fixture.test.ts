/**
 *
 * Cross-platform check with NuvenKit (iOS). With NUVEN_FIXTURE_OUT set, writes a hybrid
 * (PQXDH) envelope from this implementation for the Swift tests to open; with
 * NUVEN_FIXTURE_IN set, opens one the Swift tests wrote. Without either, it does nothing.
 */
import { readFileSync, writeFileSync } from 'node:fs';

import { fromBase64, fromUtf8, toBase64, utf8 } from './bytes.js';
import { Identity, KemPreKeys, PreKeys } from './identity.js';
import { SessionCipher } from './session-cipher.js';

const out = process.env.NUVEN_FIXTURE_OUT;
const input = process.env.NUVEN_FIXTURE_IN;

(out ? it : it.skip)('writes a web → iOS PQXDH fixture', () => {
  const alice = Identity.generate();
  const bob = Identity.generate();
  const spk = PreKeys.signed(7, bob);
  const opk = PreKeys.generate(1001);
  const kem = KemPreKeys.generate(5001, bob);
  const session = SessionCipher.startSession(alice, {
    deviceId: 'b1',
    registrationId: 1,
    identity: Identity.publicKey(bob),
    signedPreKeyId: 7,
    signedPreKey: PreKeys.publicKey(spk.pair),
    signedPreKeySignature: spk.signature,
    oneTimePreKeyId: 1001,
    oneTimePreKey: PreKeys.publicKey(opk),
    kemPreKeyId: 5001,
    kemPreKey: kem.publicKey,
    kemPreKeySignature: kem.signature,
  });
  expect(session.postQuantum).toBe(true);
  const envelope = SessionCipher.encrypt(
    utf8('web → iOS, kuantuma dayanıklı'),
    session,
    alice,
    'alice',
    'a1',
  );
  writeFileSync(
    out!,
    JSON.stringify({
      bob: {
        signingPrivate: toBase64(bob.signingPrivate),
        agreementPrivate: toBase64(bob.agreementPrivate),
      },
      signedPreKey: { id: 7, privateKey: toBase64(spk.pair.privateKey) },
      oneTimePreKey: { id: 1001, privateKey: toBase64(opk.privateKey) },
      kemPreKey: { id: 5001, seed: toBase64(kem.pair.seed) },
      kemPublicKey: toBase64(kem.publicKey),
      envelope: toBase64(envelope),
      plaintext: 'web → iOS, kuantuma dayanıklı',
    }),
  );
});

(input ? it : it.skip)('opens an iOS → web PQXDH fixture', () => {
  const f = JSON.parse(readFileSync(input!, 'utf8')) as {
    bob: { signingPrivate: string; agreementPrivate: string };
    signedPreKey: { id: number; privateKey: string };
    oneTimePreKey: { id: number; privateKey: string };
    kemPreKey: { id: number; seed: string };
    envelope: string;
    plaintext: string;
  };
  const bob = {
    signingPrivate: fromBase64(f.bob.signingPrivate),
    agreementPrivate: fromBase64(f.bob.agreementPrivate),
  };
  const payload = SessionCipher.unseal(fromBase64(f.envelope), bob);
  expect(payload.preKey?.kemCiphertext).toHaveLength(1568);
  const res = SessionCipher.decrypt(
    payload,
    null,
    bob,
    () => ({
      id: f.signedPreKey.id,
      privateKey: fromBase64(f.signedPreKey.privateKey),
    }),
    () => ({
      id: f.oneTimePreKey.id,
      privateKey: fromBase64(f.oneTimePreKey.privateKey),
    }),
    () => ({ id: f.kemPreKey.id, seed: fromBase64(f.kemPreKey.seed) }),
  );
  expect(fromUtf8(res.plaintext)).toBe(f.plaintext);
  expect(res.session.postQuantum).toBe(true);
});
