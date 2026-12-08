import { utf8 } from './bytes.js';
import {
  Identity,
  type IdentityKeyPair,
  KemPreKeys,
  PreKeys,
  type SignedKemPreKey,
} from './identity.js';
import { KEM } from './primitives.js';
import { SessionCipher } from './session-cipher.js';
import type { PreKeyBundle } from './x3dh.js';

function device(withKem: boolean) {
  const identity = Identity.generate();
  const signed = PreKeys.signed(1, identity);
  const oneTime = PreKeys.generate(1000);
  const kem = withKem ? KemPreKeys.generate(5000, identity) : null;
  const bundle: PreKeyBundle = {
    deviceId: 'd',
    registrationId: 1,
    identity: Identity.publicKey(identity),
    signedPreKeyId: signed.pair.id,
    signedPreKey: PreKeys.publicKey(signed.pair),
    signedPreKeySignature: signed.signature,
    oneTimePreKeyId: oneTime.id,
    oneTimePreKey: PreKeys.publicKey(oneTime),
    kemPreKeyId: kem?.pair.id ?? null,
    kemPreKey: kem?.publicKey ?? null,
    kemPreKeySignature: kem?.signature ?? null,
  };
  return { identity, signed, oneTime, kem, bundle };
}

function roundTrip(
  alice: IdentityKeyPair,
  bob: ReturnType<typeof device>,
  requirePostQuantum = false,
) {
  const session = SessionCipher.startSession(
    alice,
    bob.bundle,
    requirePostQuantum,
  );
  const envelope = SessionCipher.encrypt(
    utf8('merhaba'),
    session,
    alice,
    'alice',
    'a1',
  );
  const payload = SessionCipher.unseal(envelope, bob.identity);
  const out = SessionCipher.decrypt(
    payload,
    null,
    bob.identity,
    (id) => (id === bob.signed.pair.id ? bob.signed.pair : null),
    (id) => (id === bob.oneTime.id ? bob.oneTime : null),
    (id) => (bob.kem && id === bob.kem.pair.id ? bob.kem.pair : null),
  );
  return { session, payload, out };
}

describe('hybrid X25519 + ML-KEM-1024 handshake', () => {
  it('ML-KEM-1024 round-trips from a 64-byte seed', () => {
    const seed = KEM.newSeed();
    const { ciphertext, sharedSecret } = KEM.encapsulate(KEM.publicKey(seed));
    expect(ciphertext).toHaveLength(1568);
    expect(KEM.decapsulate(seed, ciphertext)).toEqual(sharedSecret);
  });

  it('uses the post-quantum handshake when the bundle has a KEM prekey', () => {
    const alice = Identity.generate();
    const bob = device(true);
    const { session, payload, out } = roundTrip(alice, bob);
    expect(session.postQuantum).toBe(true);
    expect(payload.preKey?.kemCiphertext).toHaveLength(1568);
    expect(payload.preKey?.kemPreKeyId).toBe(5000);
    expect(new TextDecoder().decode(out.plaintext)).toBe('merhaba');
    expect(out.session.postQuantum).toBe(true);
    expect(out.usedKemPreKeyId).toBe(5000);
  });

  it('falls back to classic X3DH for devices without KEM keys', () => {
    const alice = Identity.generate();
    const bob = device(false);
    const { session, payload, out } = roundTrip(alice, bob);
    expect(session.postQuantum).toBe(false);
    expect(payload.preKey?.kemCiphertext ?? null).toBeNull();
    expect(new TextDecoder().decode(out.plaintext)).toBe('merhaba');
  });

  it('refuses a stripped KEM key when post-quantum is required', () => {
    const alice = Identity.generate();
    const bob = device(false);
    expect(() => roundTrip(alice, bob, true)).toThrow('postQuantumRequired');
  });

  it('rejects a KEM prekey not signed by the identity', () => {
    const alice = Identity.generate();
    const bob = device(true);
    const forged: SignedKemPreKey = KemPreKeys.generate(
      5000,
      Identity.generate(),
    );
    bob.bundle.kemPreKey = forged.publicKey;
    bob.bundle.kemPreKeySignature = forged.signature;
    expect(() => SessionCipher.startSession(alice, bob.bundle)).toThrow(
      'invalidSignature',
    );
  });

  it('fails when the receiver lacks the KEM key the sender used', () => {
    const alice = Identity.generate();
    const bob = device(true);
    const session = SessionCipher.startSession(alice, bob.bundle);
    const envelope = SessionCipher.encrypt(
      utf8('x'),
      session,
      alice,
      'alice',
      'a1',
    );
    const payload = SessionCipher.unseal(envelope, bob.identity);
    expect(() =>
      SessionCipher.decrypt(
        payload,
        null,
        bob.identity,
        () => bob.signed.pair,
        () => bob.oneTime,
        () => null,
      ),
    ).toThrow('missingPreKey');
  });
});
