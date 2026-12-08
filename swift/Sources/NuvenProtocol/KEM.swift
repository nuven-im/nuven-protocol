import CryptoKit
import Foundation

/// ML-KEM-1024 (FIPS 203), the post-quantum half of the hybrid handshake, on CryptoKit.
/// Private keys are kept as their 64-byte seed (d ‖ z), the same form the web app uses, so
/// both apps derive identical keys. CryptoKit has ML-KEM from iOS 26; on older systems the
/// device simply doesn't publish KEM prekeys and sessions with it use classic X3DH.
public enum KEM {
    public static let seedBytes = 64
    public static let publicKeyBytes = 1568
    public static let ciphertextBytes = 1568

    public static var isAvailable: Bool {
        if #available(iOS 26.0, macOS 26.0, *) { return true }
        return false
    }

    static func newSeed() -> Data {
        var bytes = [UInt8](repeating: 0, count: seedBytes)
        precondition(SecRandomCopyBytes(kSecRandomDefault, seedBytes, &bytes) == errSecSuccess)
        return Data(bytes)
    }

    static func publicKey(seed: Data) throws -> Data {
        guard #available(iOS 26.0, macOS 26.0, *) else { throw NuvenCryptoError.postQuantumUnavailable }
        do {
            return try MLKEM1024.PrivateKey(seedRepresentation: seed, publicKey: nil).publicKey.rawRepresentation
        } catch {
            throw NuvenCryptoError.invalidKey
        }
    }

    static func encapsulate(_ publicKey: Data) throws -> (ciphertext: Data, sharedSecret: Data) {
        guard #available(iOS 26.0, macOS 26.0, *) else { throw NuvenCryptoError.postQuantumUnavailable }
        guard publicKey.count == publicKeyBytes else { throw NuvenCryptoError.invalidKey }
        do {
            let result = try MLKEM1024.PublicKey(rawRepresentation: publicKey).encapsulate()
            return (result.encapsulated, result.sharedSecret.withUnsafeBytes { Data($0) })
        } catch {
            throw NuvenCryptoError.invalidKey
        }
    }

    static func decapsulate(seed: Data, ciphertext: Data) throws -> Data {
        guard #available(iOS 26.0, macOS 26.0, *) else { throw NuvenCryptoError.postQuantumUnavailable }
        guard ciphertext.count == ciphertextBytes else { throw NuvenCryptoError.invalidMessage }
        do {
            let key = try MLKEM1024.PrivateKey(seedRepresentation: seed, publicKey: nil)
            return try key.decapsulate(ciphertext).withUnsafeBytes { Data($0) }
        } catch {
            throw NuvenCryptoError.invalidKey
        }
    }
}

/// An ML-KEM-1024 prekey (post-quantum), kept as its seed.
public struct KemPreKeyPair: Codable, Sendable {
    public let id: Int
    public let seed: Data

    public init(id: Int, seed: Data) {
        self.id = id
        self.seed = seed
    }
}

/// A KEM prekey with its public key and the identity's signature over it. One-time keys and
/// the last-resort key are both signed, so a server can't swap them.
public struct SignedKemPreKey: Codable, Sendable {
    public let pair: KemPreKeyPair
    public let publicKey: Data
    public let signature: Data

    public static func generate(id: Int, identity: IdentityKeyPair) throws -> SignedKemPreKey {
        let pair = KemPreKeyPair(id: id, seed: KEM.newSeed())
        let publicKey = try KEM.publicKey(seed: pair.seed)
        return SignedKemPreKey(pair: pair, publicKey: publicKey, signature: try identity.sign(publicKey))
    }
}
