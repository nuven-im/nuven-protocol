import { type Bytes, concat, NuvenCryptoError, zeros } from './bytes.js';
import {
  Identity,
  type IdentityKeyPair,
  type IdentityPublicKey,
  type KemPreKeyPair,
  type PreKeyPair,
} from './identity.js';
import {
  agreementPublic,
  dh,
  KDF,
  KEM,
  newPrivateKey,
  verify,
} from './primitives.js';

/** What a sender fetches from the server to start a session with one device. */
export type PreKeyBundle = {
  deviceId: string;
  registrationId: number;
  identity: IdentityPublicKey;
  signedPreKeyId: number;
  signedPreKey: Bytes;
  signedPreKeySignature: Bytes;
  oneTimePreKeyId: number | null;
  oneTimePreKey: Bytes | null;
  /** ML-KEM-1024 prekey (one-time, or the last-resort key). Absent for devices on older apps. */
  kemPreKeyId?: number | null;
  kemPreKey?: Bytes | null;
  kemPreKeySignature?: Bytes | null;
};

/** Sent alongside the first messages of a session so the recipient can run X3DH too. */
export type PreKeyHeader = {
  ephemeral: Bytes;
  signedPreKeyId: number;
  oneTimePreKeyId: number | null;
  /** Set when the session was opened with the post-quantum (hybrid) handshake. */
  kemPreKeyId?: number | null;
  kemCiphertext?: Bytes | null;
};

const INFO = 'Nuven-X3DH-v1';
/** Hybrid X25519 + ML-KEM-1024 (PQXDH): a separate label so the two can never be confused. */
const PQ_INFO = 'Nuven-PQXDH-v1';

function derive(parts: Bytes[], info: string): Bytes {
  // 32 × 0xFF prefix, as in the spec, for domain separation from other uses of the keys.
  return KDF.hkdf(
    concat(new Uint8Array(32).fill(0xff), ...parts),
    zeros(32),
    info,
    32,
  );
}

export const isPostQuantum = (h: PreKeyHeader | null | undefined) =>
  !!h?.kemCiphertext;

/** X3DH key agreement (Signal spec), identical to NuvenKit's X3DH.swift. */
export const X3DH = {
  /** Associated data binding the session to both identities (initiator first). */
  associatedData(
    initiator: IdentityPublicKey,
    responder: IdentityPublicKey,
  ): Bytes {
    return concat(Identity.combined(initiator), Identity.combined(responder));
  },

  /**
   * With a KEM prekey in the bundle the handshake is hybrid: the X25519 results and the ML-KEM
   * shared secret go into one KDF, so breaking it needs both broken. `requirePostQuantum`
   * refuses a bundle without one (a device known to support it: a stripped key is a downgrade).
   */
  initiate(
    identity: IdentityKeyPair,
    bundle: PreKeyBundle,
    requirePostQuantum = false,
  ) {
    if (
      !verify(
        bundle.identity.signing,
        bundle.signedPreKeySignature,
        bundle.signedPreKey,
      )
    ) {
      throw new NuvenCryptoError('invalidSignature');
    }
    const ephemeral = newPrivateKey();
    const parts = [
      dh(identity.agreementPrivate, bundle.signedPreKey),
      dh(ephemeral, bundle.identity.agreement),
      dh(ephemeral, bundle.signedPreKey),
    ];
    if (bundle.oneTimePreKey) parts.push(dh(ephemeral, bundle.oneTimePreKey));
    const header: PreKeyHeader = {
      ephemeral: agreementPublic(ephemeral),
      signedPreKeyId: bundle.signedPreKeyId,
      oneTimePreKeyId: bundle.oneTimePreKeyId,
    };

    if (bundle.kemPreKey && bundle.kemPreKeyId != null) {
      if (
        !bundle.kemPreKeySignature ||
        !verify(
          bundle.identity.signing,
          bundle.kemPreKeySignature,
          bundle.kemPreKey,
        )
      ) {
        throw new NuvenCryptoError('invalidSignature');
      }
      const { ciphertext, sharedSecret } = KEM.encapsulate(bundle.kemPreKey);
      parts.push(sharedSecret);
      header.kemPreKeyId = bundle.kemPreKeyId;
      header.kemCiphertext = ciphertext;
      return { sharedKey: derive(parts, PQ_INFO), header };
    }
    if (requirePostQuantum) throw new NuvenCryptoError('postQuantumRequired');
    return { sharedKey: derive(parts, INFO), header };
  },

  respond(
    identity: IdentityKeyPair,
    signedPreKey: PreKeyPair,
    oneTimePreKey: PreKeyPair | null,
    senderIdentity: IdentityPublicKey,
    header: PreKeyHeader,
    kemPreKey: KemPreKeyPair | null = null,
  ): Bytes {
    const parts = [
      dh(signedPreKey.privateKey, senderIdentity.agreement),
      dh(identity.agreementPrivate, header.ephemeral),
      dh(signedPreKey.privateKey, header.ephemeral),
    ];
    if (oneTimePreKey)
      parts.push(dh(oneTimePreKey.privateKey, header.ephemeral));
    if (header.kemCiphertext) {
      if (!kemPreKey) throw new NuvenCryptoError('missingPreKey');
      parts.push(KEM.decapsulate(kemPreKey.seed, header.kemCiphertext));
      return derive(parts, PQ_INFO);
    }
    return derive(parts, INFO);
  },
};
