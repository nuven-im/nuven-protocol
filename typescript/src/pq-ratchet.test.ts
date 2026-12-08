import type { Bytes } from './bytes.js';
import { fromUtf8, utf8 } from './bytes.js';
import type { RatchetSession } from './double-ratchet.js';
import {
  Identity,
  KemPreKeys,
  PreKeys,
  type IdentityKeyPair,
} from './identity.js';
import { SessionCipher, type SealedPayload } from './session-cipher.js';

type Party = {
  name: string;
  identity: IdentityKeyPair;
  signed: ReturnType<typeof PreKeys.signed>;
  kem: ReturnType<typeof KemPreKeys.generate>;
  session: RatchetSession | null;
  /** Simulates an app that predates the PQ ratchet: drops the flag before sending. */
  legacy?: boolean;
};

function party(name: string, legacy = false): Party {
  const identity = Identity.generate();
  return {
    name,
    identity,
    signed: PreKeys.signed(1, identity),
    kem: KemPreKeys.generate(5000, identity),
    session: null,
    legacy,
  };
}

function connect(a: Party, b: Party) {
  a.session = SessionCipher.startSession(a.identity, {
    deviceId: b.name,
    registrationId: 1,
    identity: Identity.publicKey(b.identity),
    signedPreKeyId: 1,
    signedPreKey: PreKeys.publicKey(b.signed.pair),
    signedPreKeySignature: b.signed.signature,
    oneTimePreKeyId: null,
    oneTimePreKey: null,
    kemPreKeyId: 5000,
    kemPreKey: b.kem.publicKey,
    kemPreKeySignature: b.kem.signature,
  });
}

/** Seals a message; a legacy sender doesn't advertise the PQ ratchet. */
function send(
  from: Party,
  text: string,
): { envelope: Bytes; to: Party } & { from: Party } {
  const envelope = SessionCipher.encrypt(
    utf8(text),
    from.session!,
    from.identity,
    from.name,
    from.name,
  );
  return { envelope, from, to: null as unknown as Party };
}

function receive(to: Party, from: Party, envelope: Bytes) {
  let payload: SealedPayload = SessionCipher.unseal(envelope, to.identity);
  if (from.legacy) payload = { ...payload, pqRatchet: false };
  const r = SessionCipher.decrypt(
    payload,
    to.session,
    to.identity,
    () => to.signed.pair,
    () => null,
    () => to.kem.pair,
  );
  // A legacy receiver never learns the flag.
  if (to.legacy) r.session.peerPqRatchet = false;
  to.session = r.session;
  return { text: fromUtf8(r.plaintext), headerBytes: payload.header.length };
}

describe('post-quantum ratchet', () => {
  it('switches on after the first round trip and keeps every message readable', () => {
    const a = party('a');
    const b = party('b');
    connect(a, b);
    const sizes: number[] = [];
    for (let i = 0; i < 6; i++) {
      const [from, to] = i % 2 === 0 ? [a, b] : [b, a];
      const { envelope } = send(from, `m${i}`);
      const got = receive(to, from, envelope);
      expect(got.text).toBe(`m${i}`);
      sizes.push(got.headerBytes);
    }
    // m0 classic; m1 carries B's KEM key; from m2 on a KEM key and a ciphertext.
    expect(sizes[0]).toBe(40);
    expect(sizes[1]).toBe(40 + 1 + 1568);
    expect(sizes.slice(2).every((n) => n === 40 + 1 + 1568 * 2)).toBe(true);
    expect(a.session!.peerPqRatchet).toBe(true);
    expect(b.session!.peerPqRatchet).toBe(true);
  });

  it('handles several messages in a chain and out-of-order delivery', () => {
    const a = party('a');
    const b = party('b');
    connect(a, b);
    receive(b, a, send(a, 'hi').envelope);
    receive(a, b, send(b, 'hey').envelope);
    // A sends three on a PQ chain; B reads them 3, 1, 2.
    const batch = ['x1', 'x2', 'x3'].map((t) => send(a, t).envelope);
    expect(receive(b, a, batch[2]).text).toBe('x3');
    expect(receive(b, a, batch[0]).text).toBe('x1');
    expect(receive(b, a, batch[1]).text).toBe('x2');
    // And back the other way, twice.
    expect(receive(a, b, send(b, 'y1').envelope).text).toBe('y1');
    expect(receive(a, b, send(b, 'y2').envelope).text).toBe('y2');
    expect(receive(b, a, send(a, 'z').envelope).text).toBe('z');
  });

  it('never sends PQ headers to an app that predates them', () => {
    const a = party('a');
    const old = party('old', true);
    connect(a, old);
    for (let i = 0; i < 6; i++) {
      const [from, to] = i % 2 === 0 ? [a, old] : [old, a];
      const got = receive(to, from, send(from, `m${i}`).envelope);
      expect(got.text).toBe(`m${i}`);
      expect(got.headerBytes).toBe(40);
    }
  });

  it('rejects a tampered PQ header', () => {
    const a = party('a');
    const b = party('b');
    connect(a, b);
    receive(b, a, send(a, '1').envelope);
    receive(a, b, send(b, '2').envelope);
    const payload = SessionCipher.unseal(send(a, '3').envelope, b.identity);
    payload.header[100] ^= 1; // inside the KEM public key
    expect(() =>
      SessionCipher.decrypt(
        payload,
        b.session,
        b.identity,
        () => b.signed.pair,
        () => null,
        () => b.kem.pair,
      ),
    ).toThrow();
  });
});
