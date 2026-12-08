import { type Bytes, concat, NuvenCryptoError } from './bytes.js';
import {
  agreementPublic,
  KEM,
  newPrivateKey,
  sign,
  signingPublic,
} from './primitives.js';

/** Public identity of one device: Ed25519 (signatures) ‖ X25519 (key agreement), 64 bytes. */
export type IdentityPublicKey = { signing: Bytes; agreement: Bytes };

/** Private identity. Never leaves this browser. */
export type IdentityKeyPair = {
  signingPrivate: Bytes;
  agreementPrivate: Bytes;
};

/** An X25519 key pair with an id (signed prekey or one-time prekey). */
export type PreKeyPair = { id: number; privateKey: Bytes };

export type SignedPreKey = { pair: PreKeyPair; signature: Bytes };

export const Identity = {
  generate(): IdentityKeyPair {
    return {
      signingPrivate: newPrivateKey(),
      agreementPrivate: newPrivateKey(),
    };
  },
  publicKey(pair: IdentityKeyPair): IdentityPublicKey {
    return {
      signing: signingPublic(pair.signingPrivate),
      agreement: agreementPublic(pair.agreementPrivate),
    };
  },
  combined(key: IdentityPublicKey): Bytes {
    return concat(key.signing, key.agreement);
  },
  fromCombined(data: Bytes): IdentityPublicKey {
    if (data.length !== 64) throw new NuvenCryptoError('invalidKey');
    return { signing: data.slice(0, 32), agreement: data.slice(32) };
  },
};

export const PreKeys = {
  generate(id: number): PreKeyPair {
    return { id, privateKey: newPrivateKey() };
  },
  publicKey(pair: PreKeyPair): Bytes {
    return agreementPublic(pair.privateKey);
  },
  signed(id: number, identity: IdentityKeyPair): SignedPreKey {
    const pair = PreKeys.generate(id);
    return {
      pair,
      signature: sign(identity.signingPrivate, PreKeys.publicKey(pair)),
    };
  },
};

/** An ML-KEM-1024 prekey (post-quantum), kept as its seed. Signed by the identity key. */
export type KemPreKeyPair = { id: number; seed: Bytes };

export type SignedKemPreKey = {
  pair: KemPreKeyPair;
  publicKey: Bytes;
  signature: Bytes;
};

export const KemPreKeys = {
  /** One-time keys and the last-resort key are both signed, so a server can't swap them. */
  generate(id: number, identity: IdentityKeyPair): SignedKemPreKey {
    const pair = { id, seed: KEM.newSeed() };
    const publicKey = KEM.publicKey(pair.seed);
    return {
      pair,
      publicKey,
      signature: sign(identity.signingPrivate, publicKey),
    };
  },
};
