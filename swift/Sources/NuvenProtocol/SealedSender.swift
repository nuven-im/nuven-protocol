import CryptoKit
import Foundation

/// What the recipient sees after removing the outer seal. The server never sees any of it.
public struct SealedPayload: Codable, Sendable {
    public var version = 1
    /// Sender's public contact id (may have rotated; the recipient updates its record).
    public let senderContactId: String
    public let senderDeviceId: String
    public let senderIdentity: Data
    public let preKey: PreKeyHeader?
    public let header: Data
    public let body: Data
    /// The sender reads post-quantum ratchet headers (older apps ignore this field).
    public var pqRatchet: Bool? = nil
}

/// Outer layer: ECIES to the recipient device's identity key, so the server can route the
/// envelope but cannot tell who sent it ("sealed sender").
enum SealedBox {
    private static let info = "Nuven-Sealed-v1"

    static func seal(_ payload: SealedPayload, to recipient: IdentityPublicKey) throws -> Data {
        let ephemeral = Curve25519.KeyAgreement.PrivateKey()
        let ephPub = ephemeral.publicKey.rawRepresentation
        let key = KDF.hkdf(try dh(ephemeral, recipient.agreement), salt: ephPub + recipient.agreement, info: info, count: 32)
        let json = try JSONEncoder().encode(payload)
        let box = try AES.GCM.seal(json, using: SymmetricKey(data: key), authenticating: ephPub)
        return ephPub + box.combined!
    }

    static func open(_ data: Data, identity: IdentityKeyPair) throws -> SealedPayload {
        guard data.count > 32 + 12 + 16 else { throw NuvenCryptoError.invalidMessage }
        let ephPub = Data(data.prefix(32))
        let ownAgreement = identity.publicKey.agreement
        let key = KDF.hkdf(try dh(identity.agreementKey(), ephPub), salt: ephPub + ownAgreement, info: info, count: 32)
        do {
            let box = try AES.GCM.SealedBox(combined: data.dropFirst(32))
            let json = try AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: ephPub)
            return try JSONDecoder().decode(SealedPayload.self, from: json)
        } catch {
            throw NuvenCryptoError.decryptionFailed
        }
    }
}
