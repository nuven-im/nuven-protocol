import {
  type Bytes,
  concat,
  equal,
  NuvenCryptoError,
  readU32be,
  toBase64,
  u32be,
} from './bytes.js';
import type { IdentityPublicKey, PreKeyPair } from './identity.js';
import {
  AEAD,
  agreementPublic,
  dh,
  KDF,
  KEM,
  newPrivateKey,
} from './primitives.js';
import type { PreKeyHeader } from './x3dh.js';

const MAX_SKIP = 1000;
const MAX_STORED_SKIPPED = 2000;

/**
 * Double Ratchet session state (Signal spec), wire-compatible with NuvenKit's
 * DoubleRatchet.swift. Treated as a value: `decrypt` works on a copy and the
 * caller keeps the copy only when decryption succeeded.
 */
export type RatchetSession = {
  rootKey: Bytes;
  sendingRatchetPrivate: Bytes;
  receivingRatchetPublic: Bytes | null;
  sendingChain: Bytes | null;
  receivingChain: Bytes | null;
  sendCount: number;
  receiveCount: number;
  previousSendCount: number;
  /** "<base64 dh>|<n>" → message key, for out-of-order messages. */
  skipped: Record<string, Bytes>;
  skippedOrder: string[];
  associatedData: Bytes;
  /** Present until the other side has replied, so every early message can start the session. */
  pendingPreKey: PreKeyHeader | null;
  remoteIdentity: IdentityPublicKey;
  /** Opened with the hybrid post-quantum handshake (PQXDH). */
  postQuantum?: boolean;
  /**
   * Post-quantum ratchet ("triple ratchet"): set once the other side has shown it speaks it.
   * From then on every chain carries our current ML-KEM public key, and each DH ratchet step
   * also mixes a fresh ML-KEM shared secret into the root key.
   */
  peerPqRatchet?: boolean;
  /** Our ML-KEM key for the current sending chain (seed), and its public key. */
  sendingKemSeed?: Bytes | null;
  sendingKemPublic?: Bytes | null;
  /** Ciphertext encapsulated to the other side's key, sent with every message of this chain. */
  sendingKemCiphertext?: Bytes | null;
};

export type RatchetMessage = { header: Bytes; ciphertext: Bytes };

/**
 * Header: dh(32) ‖ pn(4) ‖ n(4), 40 bytes. With the post-quantum ratchet a flags byte follows,
 * then our ML-KEM public key (bit 0) and/or the ciphertext for the other side (bit 1), 1568
 * bytes each. Only sent once the other side has shown it reads them.
 */
const KEM_PUB = 1 << 0;
const KEM_CT = 1 << 1;

function encodeHeader(
  dhPub: Bytes,
  pn: number,
  n: number,
  kemPublic?: Bytes | null,
  kemCiphertext?: Bytes | null,
) {
  const base = concat(dhPub, u32be(pn), u32be(n));
  if (!kemPublic && !kemCiphertext) return base;
  const flags = (kemPublic ? KEM_PUB : 0) | (kemCiphertext ? KEM_CT : 0);
  return concat(
    base,
    Uint8Array.of(flags),
    kemPublic ?? new Uint8Array(),
    kemCiphertext ?? new Uint8Array(),
  );
}

function decodeHeader(encoded: Bytes) {
  if (encoded.length < 40) throw new NuvenCryptoError('invalidMessage');
  const header = {
    dh: encoded.slice(0, 32),
    previousChainLength: readU32be(encoded, 32),
    messageNumber: readU32be(encoded, 36),
    kemPublic: null as Bytes | null,
    kemCiphertext: null as Bytes | null,
  };
  if (encoded.length === 40) return header;
  const flags = encoded[40];
  let at = 41;
  const take = () => {
    const part = encoded.slice(at, at + KEM.PUBLIC_BYTES);
    if (part.length !== KEM.PUBLIC_BYTES)
      throw new NuvenCryptoError('invalidMessage');
    at += KEM.PUBLIC_BYTES;
    return part;
  };
  if (flags & ~(KEM_PUB | KEM_CT)) throw new NuvenCryptoError('invalidMessage');
  if (flags & KEM_PUB) header.kemPublic = take();
  if (flags & KEM_CT) header.kemCiphertext = take();
  if (at !== encoded.length) throw new NuvenCryptoError('invalidMessage');
  return header;
}

type Header = ReturnType<typeof decodeHeader>;

/** Root KDF. With a post-quantum secret both go in, under a separate label. */
function kdfRoot(
  rootKey: Bytes,
  dhOut: Bytes,
  kemSecret?: Bytes | null,
): [Bytes, Bytes] {
  const out = kemSecret
    ? KDF.hkdf(concat(dhOut, kemSecret), rootKey, 'Nuven-Ratchet-PQ-v1', 64)
    : KDF.hkdf(dhOut, rootKey, 'Nuven-Ratchet-v1', 64);
  return [out.slice(0, 32), out.slice(32)];
}

function kdfChain(chainKey: Bytes): [next: Bytes, messageKey: Bytes] {
  return [
    KDF.hmac(chainKey, Uint8Array.of(0x02)),
    KDF.hmac(chainKey, Uint8Array.of(0x01)),
  ];
}

const skipId = (dhPub: Bytes, n: number) => `${toBase64(dhPub)}|${n}`;

export const Ratchet = {
  /** Initiator (sender of the first message), after X3DH. */
  initiator(
    sharedKey: Bytes,
    remoteSignedPreKey: Bytes,
    ad: Bytes,
    preKey: PreKeyHeader,
    remoteIdentity: IdentityPublicKey,
  ): RatchetSession {
    const ratchet = newPrivateKey();
    const [root, chain] = kdfRoot(sharedKey, dh(ratchet, remoteSignedPreKey));
    return {
      rootKey: root,
      sendingRatchetPrivate: ratchet,
      receivingRatchetPublic: remoteSignedPreKey,
      sendingChain: chain,
      receivingChain: null,
      sendCount: 0,
      receiveCount: 0,
      previousSendCount: 0,
      skipped: {},
      skippedOrder: [],
      associatedData: ad,
      pendingPreKey: preKey,
      remoteIdentity,
    };
  },

  /** Responder, after X3DH; the signed prekey is the first ratchet key. */
  responder(
    sharedKey: Bytes,
    signedPreKey: PreKeyPair,
    ad: Bytes,
    remoteIdentity: IdentityPublicKey,
  ): RatchetSession {
    return {
      rootKey: sharedKey,
      sendingRatchetPrivate: signedPreKey.privateKey,
      receivingRatchetPublic: null,
      sendingChain: null,
      receivingChain: null,
      sendCount: 0,
      receiveCount: 0,
      previousSendCount: 0,
      skipped: {},
      skippedOrder: [],
      associatedData: ad,
      pendingPreKey: null,
      remoteIdentity,
    };
  },

  /** Mutates `s`. */
  encrypt(s: RatchetSession, plaintext: Bytes): RatchetMessage {
    if (!s.sendingChain) throw new NuvenCryptoError('unknownSession');
    const [next, messageKey] = kdfChain(s.sendingChain);
    s.sendingChain = next;
    if (s.peerPqRatchet && !s.sendingKemSeed) {
      // First message of this chain since we learned the other side speaks the PQ ratchet.
      s.sendingKemSeed = KEM.newSeed();
      s.sendingKemPublic = KEM.publicKey(s.sendingKemSeed);
    }
    const header = encodeHeader(
      agreementPublic(s.sendingRatchetPrivate),
      s.previousSendCount,
      s.sendCount,
      s.peerPqRatchet ? s.sendingKemPublic : null,
      s.peerPqRatchet ? s.sendingKemCiphertext : null,
    );
    s.sendCount += 1;
    const ciphertext = AEAD.seal(
      plaintext,
      messageKey,
      concat(s.associatedData, header),
    );
    return { header, ciphertext };
  },

  /** Mutates `s`; call it on a copy (see `clone`). */
  decrypt(s: RatchetSession, message: RatchetMessage): Bytes {
    const header = decodeHeader(message.header);
    const ad = concat(s.associatedData, message.header);

    const key = skipId(header.dh, header.messageNumber);
    const stored = s.skipped[key];
    if (stored) {
      const plain = AEAD.open(message.ciphertext, stored, ad);
      delete s.skipped[key];
      s.skippedOrder = s.skippedOrder.filter((k) => k !== key);
      return plain;
    }

    if (!equal(header.dh, s.receivingRatchetPublic)) {
      skipMessages(s, header.previousChainLength);
      ratchetStep(s, header);
    }
    skipMessages(s, header.messageNumber);
    if (!s.receivingChain) throw new NuvenCryptoError('invalidMessage');
    const [next, mk] = kdfChain(s.receivingChain);
    s.receivingChain = next;
    s.receiveCount += 1;
    const plain = AEAD.open(message.ciphertext, mk, ad);
    // The other side has our reply-capable state now; stop attaching the prekey header.
    s.pendingPreKey = null;
    return plain;
  },

  clone(s: RatchetSession): RatchetSession {
    return structuredClone(s);
  },
};

function skipMessages(s: RatchetSession, until: number) {
  if (!s.receivingChain || !s.receivingRatchetPublic) return;
  if (until < s.receiveCount) return;
  if (until - s.receiveCount > MAX_SKIP)
    throw new NuvenCryptoError('tooManySkippedMessages');
  let chain = s.receivingChain;
  while (s.receiveCount < until) {
    const [next, mk] = kdfChain(chain);
    const id = skipId(s.receivingRatchetPublic, s.receiveCount);
    s.skipped[id] = mk;
    s.skippedOrder.push(id);
    chain = next;
    s.receiveCount += 1;
  }
  s.receivingChain = chain;
  while (s.skippedOrder.length > MAX_STORED_SKIPPED) {
    const oldest = s.skippedOrder.shift();
    if (oldest) delete s.skipped[oldest];
  }
}

function ratchetStep(s: RatchetSession, header: Header) {
  const remoteDH = header.dh;
  s.previousSendCount = s.sendCount;
  s.sendCount = 0;
  s.receiveCount = 0;
  s.receivingRatchetPublic = remoteDH;

  // Their new chain may carry a secret encapsulated to the key of our last chain.
  let incoming: Bytes | null = null;
  if (header.kemCiphertext) {
    if (!s.sendingKemSeed) throw new NuvenCryptoError('invalidMessage');
    incoming = KEM.decapsulate(s.sendingKemSeed, header.kemCiphertext);
  }
  [s.rootKey, s.receivingChain] = kdfRoot(
    s.rootKey,
    dh(s.sendingRatchetPrivate, remoteDH),
    incoming,
  );

  // Our new chain: fresh DH key, fresh ML-KEM key, and a secret for their advertised key.
  const next = newPrivateKey();
  s.sendingRatchetPrivate = next;
  s.sendingKemSeed = null;
  s.sendingKemPublic = null;
  s.sendingKemCiphertext = null;
  let outgoing: Bytes | null = null;
  if (header.kemPublic) {
    const { ciphertext, sharedSecret } = KEM.encapsulate(header.kemPublic);
    s.sendingKemCiphertext = ciphertext;
    outgoing = sharedSecret;
    // A header with a KEM key proves the other side reads PQ headers too.
    s.peerPqRatchet = true;
  }
  [s.rootKey, s.sendingChain] = kdfRoot(
    s.rootKey,
    dh(next, remoteDH),
    outgoing,
  );
}
