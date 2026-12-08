import { type Bytes, equal, NuvenCryptoError, randomBytes } from './bytes.js';
import { AESGCM, sha256 } from './primitives.js';

/** A file encrypted for upload; `key` and `digest` travel inside the E2E message. */
export type EncryptedAttachment = {
  ciphertext: Bytes;
  key: Bytes;
  digest: Bytes;
};

/** A fresh AES-256-GCM key per file, plus SHA-256 of the ciphertext (AttachmentCipher.swift). */
export const AttachmentCipher = {
  encrypt(plaintext: Bytes): EncryptedAttachment {
    const key = randomBytes(32);
    const ciphertext = AESGCM.seal(plaintext, key);
    return { ciphertext, key, digest: sha256(ciphertext) };
  },

  decrypt(ciphertext: Bytes, key: Bytes, digest: Bytes): Bytes {
    if (key.length !== 32 || !equal(sha256(ciphertext), digest)) {
      throw new NuvenCryptoError('decryptionFailed');
    }
    return AESGCM.open(ciphertext, key);
  },
};
