import CryptoKit
import Foundation

/// A file encrypted for upload. `key` and `digest` travel inside the end-to-end encrypted
/// message; the server only ever stores `ciphertext`.
public struct EncryptedAttachment: Sendable {
    public let ciphertext: Data
    public let key: Data
    public let digest: Data
}

/// Per-file encryption: a fresh random AES-256-GCM key for every attachment, plus a SHA-256
/// of the ciphertext so a swapped or truncated blob is rejected before decryption.
public enum AttachmentCipher {
    public static func encrypt(_ plaintext: Data) throws -> EncryptedAttachment {
        let key = SymmetricKey(size: .bits256)
        let ciphertext = try AES.GCM.seal(plaintext, using: key).combined!
        return EncryptedAttachment(
            ciphertext: ciphertext,
            key: key.withUnsafeBytes { Data($0) },
            digest: Data(SHA256.hash(data: ciphertext))
        )
    }

    public static func decrypt(_ ciphertext: Data, key: Data, digest: Data) throws -> Data {
        guard key.count == 32, Data(SHA256.hash(data: ciphertext)) == digest else {
            throw NuvenCryptoError.decryptionFailed
        }
        do {
            return try AES.GCM.open(AES.GCM.SealedBox(combined: ciphertext), using: SymmetricKey(data: key))
        } catch {
            throw NuvenCryptoError.decryptionFailed
        }
    }
}
