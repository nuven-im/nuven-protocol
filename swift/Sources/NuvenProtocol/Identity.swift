import CryptoKit
import Foundation

/// Public identity of one device: Ed25519 (signatures) ‖ X25519 (key agreement), 64 bytes.
public struct IdentityPublicKey: Codable, Hashable, Sendable {
    public let signing: Data
    public let agreement: Data

    public init(signing: Data, agreement: Data) {
        self.signing = signing
        self.agreement = agreement
    }

    public init(combined: Data) throws {
        guard combined.count == 64 else { throw NuvenCryptoError.invalidKey }
        signing = Data(combined.prefix(32))
        agreement = Data(combined.suffix(32))
    }

    public var combined: Data { signing + agreement }

    func signingKey() throws -> Curve25519.Signing.PublicKey {
        do { return try .init(rawRepresentation: signing) } catch { throw NuvenCryptoError.invalidKey }
    }

    func agreementKey() throws -> Curve25519.KeyAgreement.PublicKey {
        do { return try .init(rawRepresentation: agreement) } catch { throw NuvenCryptoError.invalidKey }
    }
}

/// Private identity. Never leaves the device.
public struct IdentityKeyPair: Codable, Sendable {
    public let signingPrivate: Data
    public let agreementPrivate: Data

    public static func generate() -> IdentityKeyPair {
        IdentityKeyPair(
            signingPrivate: Curve25519.Signing.PrivateKey().rawRepresentation,
            agreementPrivate: Curve25519.KeyAgreement.PrivateKey().rawRepresentation
        )
    }

    public var publicKey: IdentityPublicKey {
        IdentityPublicKey(
            signing: try! Curve25519.Signing.PrivateKey(rawRepresentation: signingPrivate).publicKey.rawRepresentation,
            agreement: try! Curve25519.KeyAgreement.PrivateKey(rawRepresentation: agreementPrivate).publicKey.rawRepresentation
        )
    }

    func sign(_ data: Data) throws -> Data {
        try Curve25519.Signing.PrivateKey(rawRepresentation: signingPrivate).signature(for: data)
    }

    func agreementKey() throws -> Curve25519.KeyAgreement.PrivateKey {
        try .init(rawRepresentation: agreementPrivate)
    }
}

/// An X25519 key pair with an id (signed prekey or one-time prekey).
public struct PreKeyPair: Codable, Sendable {
    public let id: Int
    public let privateKey: Data

    public static func generate(id: Int) -> PreKeyPair {
        PreKeyPair(id: id, privateKey: Curve25519.KeyAgreement.PrivateKey().rawRepresentation)
    }

    public var publicKey: Data {
        try! Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateKey).publicKey.rawRepresentation
    }

    func key() throws -> Curve25519.KeyAgreement.PrivateKey { try .init(rawRepresentation: privateKey) }
}

public struct SignedPreKey: Codable, Sendable {
    public let pair: PreKeyPair
    public let signature: Data

    public static func generate(id: Int, identity: IdentityKeyPair) throws -> SignedPreKey {
        let pair = PreKeyPair.generate(id: id)
        return SignedPreKey(pair: pair, signature: try identity.sign(pair.publicKey))
    }
}

func dh(_ priv: Curve25519.KeyAgreement.PrivateKey, _ pub: Data) throws -> Data {
    do {
        return try priv.sharedSecretFromKeyAgreement(with: .init(rawRepresentation: pub)).data
    } catch {
        throw NuvenCryptoError.invalidKey
    }
}
