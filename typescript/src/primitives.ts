import { gcm } from '@noble/ciphers/aes.js';
import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';

import {
  type Bytes,
  concat,
  NuvenCryptoError,
  randomBytes,
  utf8,
  zeros,
} from './bytes.js';

/**
 * The primitives CryptoKit gives the iOS app, on audited pure-JS code (noble):
 * X25519, Ed25519, HKDF/HMAC-SHA256 and AES-256-GCM. Synchronous, so the
 * ratchet code reads like its Swift original.
 */

export const KDF = {
  hkdf(ikm: Bytes, salt: Bytes, info: string, count: number): Bytes {
    return hkdf(sha256, ikm, salt, utf8(info), count);
  },
  hmac(key: Bytes, message: Bytes): Bytes {
    return hmac(sha256, key, message);
  },
};

export function newPrivateKey(): Bytes {
  return randomBytes(32);
}

export function agreementPublic(priv: Bytes): Bytes {
  return x25519.getPublicKey(priv);
}

export function signingPublic(priv: Bytes): Bytes {
  return ed25519.getPublicKey(priv);
}

/** X25519. Rejects low-order points, like CryptoKit. */
export function dh(priv: Bytes, pub: Bytes): Bytes {
  try {
    return x25519.getSharedSecret(priv, pub);
  } catch {
    throw new NuvenCryptoError('invalidKey');
  }
}

export function sign(priv: Bytes, message: Bytes): Bytes {
  return ed25519.sign(message, priv);
}

export function verify(pub: Bytes, signature: Bytes, message: Bytes): boolean {
  try {
    return ed25519.verify(signature, message, pub);
  } catch {
    return false;
  }
}

/** AES-256-GCM in CryptoKit's "combined" layout: nonce ‖ ciphertext ‖ tag. */
export const AESGCM = {
  seal(plaintext: Bytes, key: Bytes, aad?: Bytes): Bytes {
    const nonce = randomBytes(12);
    return concat(nonce, gcm(key, nonce, aad).encrypt(plaintext));
  },
  open(combined: Bytes, key: Bytes, aad?: Bytes): Bytes {
    if (combined.length < 28) throw new NuvenCryptoError('decryptionFailed');
    try {
      return gcm(key, combined.subarray(0, 12), aad).decrypt(
        combined.subarray(12),
      );
    } catch {
      throw new NuvenCryptoError('decryptionFailed');
    }
  },
};

/** AES-256-GCM with key and nonce derived from a single-use message key (nonce not sent). */
export const AEAD = {
  seal(plaintext: Bytes, messageKey: Bytes, ad: Bytes): Bytes {
    const { key, nonce } = expand(messageKey);
    return gcm(key, nonce, ad).encrypt(plaintext);
  },
  open(ciphertext: Bytes, messageKey: Bytes, ad: Bytes): Bytes {
    if (ciphertext.length < 16) throw new NuvenCryptoError('invalidMessage');
    const { key, nonce } = expand(messageKey);
    try {
      return gcm(key, nonce, ad).decrypt(ciphertext);
    } catch {
      throw new NuvenCryptoError('decryptionFailed');
    }
  },
};

function expand(messageKey: Bytes) {
  const material = KDF.hkdf(messageKey, zeros(32), 'Nuven-MessageKeys', 44);
  return { key: material.slice(0, 32), nonce: material.slice(32) };
}

/**
 * ML-KEM-1024 (FIPS 203), the post-quantum half of the hybrid handshake. A private key is kept
 * as its 64-byte seed (d ‖ z, FIPS 203), the same form CryptoKit's `seedRepresentation` uses,
 * so both apps derive identical keys from it.
 */
export const KEM = {
  SEED_BYTES: 64,
  PUBLIC_BYTES: 1568,
  CIPHERTEXT_BYTES: 1568,
  newSeed(): Bytes {
    return randomBytes(64);
  },
  publicKey(seed: Bytes): Bytes {
    return ml_kem1024.keygen(seed).publicKey;
  },
  encapsulate(publicKey: Bytes): { ciphertext: Bytes; sharedSecret: Bytes } {
    if (publicKey.length !== 1568) throw new NuvenCryptoError('invalidKey');
    try {
      const { cipherText, sharedSecret } = ml_kem1024.encapsulate(publicKey);
      return { ciphertext: cipherText, sharedSecret };
    } catch {
      throw new NuvenCryptoError('invalidKey');
    }
  },
  decapsulate(seed: Bytes, ciphertext: Bytes): Bytes {
    if (ciphertext.length !== 1568)
      throw new NuvenCryptoError('invalidMessage');
    return ml_kem1024.decapsulate(
      ciphertext,
      ml_kem1024.keygen(seed).secretKey,
    );
  },
};

export { sha256 };
