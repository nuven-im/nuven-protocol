import CryptoKit
import Foundation

/// What a sender fetches from the server to start a session with one device.
public struct PreKeyBundle: Sendable {
    public let deviceId: String
    public let registrationId: Int
    public let identity: IdentityPublicKey
    public let signedPreKeyId: Int
    public let signedPreKey: Data
    public let signedPreKeySignature: Data
    public let oneTimePreKeyId: Int?
    public let oneTimePreKey: Data?
    /// ML-KEM-1024 prekey (one-time, or the last-resort key). Nil for devices on older apps.
    public let kemPreKeyId: Int?
    public let kemPreKey: Data?
    public let kemPreKeySignature: Data?

    public init(
        deviceId: String, registrationId: Int, identity: IdentityPublicKey,
        signedPreKeyId: Int, signedPreKey: Data, signedPreKeySignature: Data,
        oneTimePreKeyId: Int?, oneTimePreKey: Data?,
        kemPreKeyId: Int? = nil, kemPreKey: Data? = nil, kemPreKeySignature: Data? = nil
    ) {
        self.kemPreKeyId = kemPreKeyId
        self.kemPreKey = kemPreKey
        self.kemPreKeySignature = kemPreKeySignature
        self.deviceId = deviceId
        self.registrationId = registrationId
        self.identity = identity
        self.signedPreKeyId = signedPreKeyId
        self.signedPreKey = signedPreKey
        self.signedPreKeySignature = signedPreKeySignature
        self.oneTimePreKeyId = oneTimePreKeyId
        self.oneTimePreKey = oneTimePreKey
    }
}

/// Sent alongside the first messages of a session so the recipient can run X3DH too.
public struct PreKeyHeader: Codable, Sendable, Equatable {
    public let ephemeral: Data
    public let signedPreKeyId: Int
    public let oneTimePreKeyId: Int?
    /// Set when the session was opened with the post-quantum (hybrid) handshake.
    public var kemPreKeyId: Int?
    public var kemCiphertext: Data?

    public init(ephemeral: Data, signedPreKeyId: Int, oneTimePreKeyId: Int?, kemPreKeyId: Int? = nil, kemCiphertext: Data? = nil) {
        self.ephemeral = ephemeral
        self.signedPreKeyId = signedPreKeyId
        self.oneTimePreKeyId = oneTimePreKeyId
        self.kemPreKeyId = kemPreKeyId
        self.kemCiphertext = kemCiphertext
    }

    public var isPostQuantum: Bool { kemCiphertext != nil }
}

/// X3DH key agreement (Signal spec) on CryptoKit primitives.
enum X3DH {
    private static let info = "Nuven-X3DH-v1"
    /// Hybrid X25519 + ML-KEM-1024 (PQXDH): a separate label so the two can never be confused.
    private static let pqInfo = "Nuven-PQXDH-v1"

    private static func derive(_ parts: [Data], info: String) -> Data {
        // 32 × 0xFF prefix, as in the spec, for domain separation from other uses of the keys.
        KDF.hkdf(Data(repeating: 0xFF, count: 32) + parts.reduce(Data(), +), salt: Data(count: 32), info: info, count: 32)
    }

    /// Associated data binding the session to both identities (initiator first).
    static func associatedData(initiator: IdentityPublicKey, responder: IdentityPublicKey) -> Data {
        initiator.combined + responder.combined
    }

    /// With a KEM prekey in the bundle (and ML-KEM on this system) the handshake is hybrid: the
    /// X25519 results and the ML-KEM shared secret go into one KDF, so breaking it needs both.
    /// `requirePostQuantum` refuses a bundle without one (a stripped key is a downgrade).
    static func initiate(identity: IdentityKeyPair, bundle: PreKeyBundle, requirePostQuantum: Bool = false) throws
        -> (sharedKey: Data, header: PreKeyHeader)
    {
        guard try bundle.identity.signingKey().isValidSignature(bundle.signedPreKeySignature, for: bundle.signedPreKey) else {
            throw NuvenCryptoError.invalidSignature
        }
        let ephemeral = Curve25519.KeyAgreement.PrivateKey()
        var parts = [
            try dh(identity.agreementKey(), bundle.signedPreKey),
            try dh(ephemeral, bundle.identity.agreement),
            try dh(ephemeral, bundle.signedPreKey),
        ]
        if let opk = bundle.oneTimePreKey { parts.append(try dh(ephemeral, opk)) }
        var header = PreKeyHeader(
            ephemeral: ephemeral.publicKey.rawRepresentation,
            signedPreKeyId: bundle.signedPreKeyId,
            oneTimePreKeyId: bundle.oneTimePreKeyId
        )

        if let kemKey = bundle.kemPreKey, let kemId = bundle.kemPreKeyId, KEM.isAvailable {
            guard let signature = bundle.kemPreKeySignature,
                  try bundle.identity.signingKey().isValidSignature(signature, for: kemKey) else {
                throw NuvenCryptoError.invalidSignature
            }
            let (ciphertext, secret) = try KEM.encapsulate(kemKey)
            parts.append(secret)
            header.kemPreKeyId = kemId
            header.kemCiphertext = ciphertext
            return (derive(parts, info: pqInfo), header)
        }
        if requirePostQuantum { throw NuvenCryptoError.postQuantumRequired }
        return (derive(parts, info: info), header)
    }

    static func respond(
        identity: IdentityKeyPair,
        signedPreKey: PreKeyPair,
        oneTimePreKey: PreKeyPair?,
        senderIdentity: IdentityPublicKey,
        header: PreKeyHeader,
        kemPreKey: KemPreKeyPair? = nil
    ) throws -> Data {
        var parts = [
            try dh(signedPreKey.key(), senderIdentity.agreement),
            try dh(identity.agreementKey(), header.ephemeral),
            try dh(signedPreKey.key(), header.ephemeral),
        ]
        if let opk = oneTimePreKey { parts.append(try dh(opk.key(), header.ephemeral)) }
        if let ciphertext = header.kemCiphertext {
            guard let kemPreKey else { throw NuvenCryptoError.missingPreKey }
            parts.append(try KEM.decapsulate(seed: kemPreKey.seed, ciphertext: ciphertext))
            return derive(parts, info: pqInfo)
        }
        return derive(parts, info: info)
    }
}
