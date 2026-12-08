import {
  type Bytes,
  concat,
  equal,
  fromBase64,
  fromUtf8,
  NuvenCryptoError,
  toBase64,
  utf8,
} from './bytes.js';
import { Ratchet, type RatchetSession } from './double-ratchet.js';
import {
  Identity,
  type IdentityKeyPair,
  type IdentityPublicKey,
  type KemPreKeyPair,
  type PreKeyPair,
} from './identity.js';
import { AESGCM, agreementPublic, dh, KDF, newPrivateKey } from './primitives.js';
import {
  isPostQuantum,
  type PreKeyBundle,
  type PreKeyHeader,
  X3DH,
} from './x3dh.js';

/** What the recipient sees after removing the outer seal. The server never sees any of it. */
export type SealedPayload = {
  senderContactId: string;
  senderDeviceId: string;
  senderIdentity: Bytes;
  preKey: PreKeyHeader | null;
  header: Bytes;
  body: Bytes;
  /** The sender reads post-quantum ratchet headers (old apps ignore this field). */
  pqRatchet?: boolean;
};

const SEALED_INFO = 'Nuven-Sealed-v1';

/** JSON exactly as Swift's JSONEncoder writes SealedPayload (Data → base64, nil → omitted). */
function encodePayload(p: SealedPayload): Bytes {
  const json: Record<string, unknown> = {
    version: 1,
    senderContactId: p.senderContactId,
    senderDeviceId: p.senderDeviceId,
    senderIdentity: toBase64(p.senderIdentity),
    header: toBase64(p.header),
    body: toBase64(p.body),
    ...(p.pqRatchet && { pqRatchet: true }),
  };
  if (p.preKey) {
    json.preKey = {
      ephemeral: toBase64(p.preKey.ephemeral),
      signedPreKeyId: p.preKey.signedPreKeyId,
      ...(p.preKey.oneTimePreKeyId != null && {
        oneTimePreKeyId: p.preKey.oneTimePreKeyId,
      }),
      ...(p.preKey.kemCiphertext &&
        p.preKey.kemPreKeyId != null && {
          kemPreKeyId: p.preKey.kemPreKeyId,
          kemCiphertext: toBase64(p.preKey.kemCiphertext),
        }),
    };
  }
  return utf8(JSON.stringify(json));
}

function decodePayload(data: Bytes): SealedPayload {
  const j = JSON.parse(fromUtf8(data)) as {
    senderContactId: string;
    senderDeviceId: string;
    senderIdentity: string;
    preKey?: {
      ephemeral: string;
      signedPreKeyId: number;
      oneTimePreKeyId?: number | null;
      kemPreKeyId?: number | null;
      kemCiphertext?: string | null;
    } | null;
    header: string;
    body: string;
    pqRatchet?: boolean;
  };
  if (
    typeof j.senderContactId !== 'string' ||
    typeof j.senderDeviceId !== 'string' ||
    typeof j.senderIdentity !== 'string'
  ) {
    throw new NuvenCryptoError('invalidMessage');
  }
  return {
    senderContactId: j.senderContactId,
    senderDeviceId: j.senderDeviceId,
    senderIdentity: fromBase64(j.senderIdentity),
    preKey: j.preKey
      ? {
          ephemeral: fromBase64(j.preKey.ephemeral),
          signedPreKeyId: j.preKey.signedPreKeyId,
          oneTimePreKeyId: j.preKey.oneTimePreKeyId ?? null,
          kemPreKeyId: j.preKey.kemPreKeyId ?? null,
          kemCiphertext: j.preKey.kemCiphertext
            ? fromBase64(j.preKey.kemCiphertext)
            : null,
        }
      : null,
    header: fromBase64(j.header),
    body: fromBase64(j.body),
    pqRatchet: j.pqRatchet === true,
  };
}

/** Outer layer: ECIES to the recipient device's identity key ("sealed sender"). */
const SealedBox = {
  seal(payload: SealedPayload, recipient: IdentityPublicKey): Bytes {
    const ephemeral = newPrivateKey();
    const ephPub = agreementPublic(ephemeral);
    const key = KDF.hkdf(
      dh(ephemeral, recipient.agreement),
      concat(ephPub, recipient.agreement),
      SEALED_INFO,
      32,
    );
    return concat(ephPub, AESGCM.seal(encodePayload(payload), key, ephPub));
  },

  open(data: Bytes, identity: IdentityKeyPair): SealedPayload {
    if (data.length <= 32 + 12 + 16)
      throw new NuvenCryptoError('invalidMessage');
    const ephPub = data.slice(0, 32);
    const ownAgreement = agreementPublic(identity.agreementPrivate);
    const key = KDF.hkdf(
      dh(identity.agreementPrivate, ephPub),
      concat(ephPub, ownAgreement),
      SEALED_INFO,
      32,
    );
    try {
      return decodePayload(AESGCM.open(data.subarray(32), key, ephPub));
    } catch {
      throw new NuvenCryptoError('decryptionFailed');
    }
  },
};

/** X3DH + Double Ratchet + sealed sender, as NuvenKit's SessionCipher.swift. */
export const SessionCipher = {
  startSession(
    identity: IdentityKeyPair,
    bundle: PreKeyBundle,
    requirePostQuantum = false,
  ): RatchetSession {
    const { sharedKey, header } = X3DH.initiate(
      identity,
      bundle,
      requirePostQuantum,
    );
    const session = Ratchet.initiator(
      sharedKey,
      bundle.signedPreKey,
      X3DH.associatedData(Identity.publicKey(identity), bundle.identity),
      header,
      bundle.identity,
    );
    session.postQuantum = isPostQuantum(header);
    return session;
  },

  /** Encrypts and seals for one remote device. Mutates `session`. */
  encrypt(
    plaintext: Bytes,
    session: RatchetSession,
    identity: IdentityKeyPair,
    senderContactId: string,
    senderDeviceId: string,
  ): Bytes {
    const msg = Ratchet.encrypt(session, plaintext);
    return SealedBox.seal(
      {
        senderContactId,
        senderDeviceId,
        senderIdentity: Identity.combined(Identity.publicKey(identity)),
        preKey: session.pendingPreKey,
        header: msg.header,
        body: msg.ciphertext,
        pqRatchet: true,
      },
      session.remoteIdentity,
    );
  },

  unseal(envelope: Bytes, identity: IdentityKeyPair): SealedPayload {
    return SealedBox.open(envelope, identity);
  },

  /**
   * Decrypts an unsealed payload. Without a usable session (or when the payload starts a
   * new one) X3DH runs with our prekeys. Persist the returned session only on success.
   */
  decrypt(
    payload: SealedPayload,
    existing: RatchetSession | null,
    identity: IdentityKeyPair,
    signedPreKey: (id: number) => PreKeyPair | null,
    oneTimePreKey: (id: number) => PreKeyPair | null,
    kemPreKey: (id: number) => KemPreKeyPair | null = () => null,
  ): {
    plaintext: Bytes;
    session: RatchetSession;
    usedOneTimePreKeyId: number | null;
    usedKemPreKeyId: number | null;
  } {
    const senderIdentity = Identity.fromCombined(payload.senderIdentity);
    const message = { header: payload.header, ciphertext: payload.body };

    if (
      existing &&
      equal(Identity.combined(existing.remoteIdentity), payload.senderIdentity)
    ) {
      const copy = Ratchet.clone(existing);
      try {
        const plaintext = Ratchet.decrypt(copy, message);
        if (payload.pqRatchet) copy.peerPqRatchet = true;
        return {
          plaintext,
          session: copy,
          usedOneTimePreKeyId: null,
          usedKemPreKeyId: null,
        };
      } catch {
        // Fall through: maybe the sender started a fresh session.
      }
    }

    const pre = payload.preKey;
    if (!pre) throw new NuvenCryptoError('unknownSession');
    const spk = signedPreKey(pre.signedPreKeyId);
    if (!spk) throw new NuvenCryptoError('missingPreKey');
    let opk: PreKeyPair | null = null;
    if (pre.oneTimePreKeyId != null) {
      opk = oneTimePreKey(pre.oneTimePreKeyId);
      if (!opk) throw new NuvenCryptoError('missingPreKey');
    }
    let kpk: KemPreKeyPair | null = null;
    if (pre.kemCiphertext) {
      if (pre.kemPreKeyId == null) throw new NuvenCryptoError('invalidMessage');
      kpk = kemPreKey(pre.kemPreKeyId);
      if (!kpk) throw new NuvenCryptoError('missingPreKey');
    }
    const sk = X3DH.respond(identity, spk, opk, senderIdentity, pre, kpk);
    const session = Ratchet.responder(
      sk,
      spk,
      X3DH.associatedData(senderIdentity, Identity.publicKey(identity)),
      senderIdentity,
    );
    session.postQuantum = isPostQuantum(pre);
    const plaintext = Ratchet.decrypt(session, message);
    if (payload.pqRatchet) session.peerPqRatchet = true;
    return {
      plaintext,
      session,
      usedOneTimePreKeyId: opk?.id ?? null,
      usedKemPreKeyId: kpk?.id ?? null,
    };
  },
};
