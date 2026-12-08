import CryptoKit
import Foundation

public enum NuvenCryptoError: Error, Equatable, Sendable {
    case invalidKey
    case invalidSignature
    case invalidMessage
    case decryptionFailed
    case tooManySkippedMessages
    case missingPreKey
    case unknownSession
    /// The remote device is known to support the hybrid handshake but its bundle had no KEM key.
    case postQuantumRequired
    /// This system has no ML-KEM (CryptoKit before iOS 26).
    case postQuantumUnavailable
}

extension Data {
    init(bigEndian value: UInt32) {
        var v = value.bigEndian
        self = Swift.withUnsafeBytes(of: &v) { Data($0) }
    }

    func uint32(at offset: Int) -> UInt32 {
        var v: UInt32 = 0
        for i in 0..<4 { v = (v << 8) | UInt32(self[self.startIndex + offset + i]) }
        return v
    }
}

enum KDF {
    /// HKDF-SHA256.
    static func hkdf(_ ikm: Data, salt: Data, info: String, count: Int) -> Data {
        let key = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: ikm),
            salt: salt,
            info: Data(info.utf8),
            outputByteCount: count
        )
        return key.withUnsafeBytes { Data($0) }
    }

    static func hmac(_ key: Data, _ message: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: message, using: SymmetricKey(data: key)))
    }
}

extension SharedSecret {
    var data: Data { withUnsafeBytes { Data($0) } }
}

/// AES-256-GCM with a key and nonce derived from a single-use message key.
enum AEAD {
    static func seal(_ plaintext: Data, messageKey: Data, ad: Data) throws -> Data {
        let (key, nonce) = expand(messageKey)
        return try AES.GCM.seal(plaintext, using: key, nonce: nonce, authenticating: ad).combined!
            .dropFirst(12) // nonce is derived, not transmitted
    }

    static func open(_ ciphertext: Data, messageKey: Data, ad: Data) throws -> Data {
        let (key, nonce) = expand(messageKey)
        guard ciphertext.count >= 16 else { throw NuvenCryptoError.invalidMessage }
        do {
            let box = try AES.GCM.SealedBox(combined: Data(nonce) + ciphertext)
            return try AES.GCM.open(box, using: key, authenticating: ad)
        } catch {
            throw NuvenCryptoError.decryptionFailed
        }
    }

    private static func expand(_ messageKey: Data) -> (SymmetricKey, AES.GCM.Nonce) {
        let material = KDF.hkdf(messageKey, salt: Data(count: 32), info: "Nuven-MessageKeys", count: 44)
        return (SymmetricKey(data: material.prefix(32)), try! AES.GCM.Nonce(data: material.suffix(12)))
    }
}
