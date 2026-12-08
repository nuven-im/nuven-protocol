import CryptoKit
import Foundation

/// Per-message header of the Double Ratchet: dh(32) ‖ pn(4) ‖ n(4), 40 bytes. With the
/// post-quantum ratchet a flags byte follows, then our ML-KEM public key (bit 0) and/or the
/// ciphertext for the other side (bit 1), 1568 bytes each — only sent once the other side has
/// shown it reads them.
public struct RatchetHeader: Sendable, Equatable {
    public let dh: Data
    public let previousChainLength: UInt32
    public let messageNumber: UInt32
    public let kemPublic: Data?
    public let kemCiphertext: Data?

    private static let kemPub: UInt8 = 1 << 0
    private static let kemCt: UInt8 = 1 << 1

    var encoded: Data {
        var out = dh + Data(bigEndian: previousChainLength) + Data(bigEndian: messageNumber)
        guard kemPublic != nil || kemCiphertext != nil else { return out }
        out.append((kemPublic != nil ? Self.kemPub : 0) | (kemCiphertext != nil ? Self.kemCt : 0))
        if let kemPublic { out += kemPublic }
        if let kemCiphertext { out += kemCiphertext }
        return out
    }

    init(dh: Data, previousChainLength: UInt32, messageNumber: UInt32, kemPublic: Data? = nil, kemCiphertext: Data? = nil) {
        self.dh = dh
        self.previousChainLength = previousChainLength
        self.messageNumber = messageNumber
        self.kemPublic = kemPublic
        self.kemCiphertext = kemCiphertext
    }

    init(encoded raw: Data) throws {
        let encoded = Data(raw)
        guard encoded.count >= 40 else { throw NuvenCryptoError.invalidMessage }
        dh = Data(encoded.prefix(32))
        previousChainLength = encoded.uint32(at: 32)
        messageNumber = encoded.uint32(at: 36)
        guard encoded.count > 40 else {
            kemPublic = nil
            kemCiphertext = nil
            return
        }
        let flags = encoded[encoded.startIndex + 40]
        guard flags & ~(Self.kemPub | Self.kemCt) == 0 else { throw NuvenCryptoError.invalidMessage }
        var at = 41
        func take() throws -> Data {
            guard encoded.count >= at + KEM.publicKeyBytes else { throw NuvenCryptoError.invalidMessage }
            let part = encoded.subdata(in: at..<(at + KEM.publicKeyBytes))
            at += KEM.publicKeyBytes
            return part
        }
        kemPublic = flags & Self.kemPub != 0 ? try take() : nil
        kemCiphertext = flags & Self.kemCt != 0 ? try take() : nil
        guard at == encoded.count else { throw NuvenCryptoError.invalidMessage }
    }
}

public struct RatchetMessage: Sendable {
    public let header: Data
    public let ciphertext: Data
}

/// Double Ratchet session state (Signal spec). A value type: decryption works on a copy
/// and the caller only persists the new state when decryption succeeded.
public struct RatchetSession: Codable, Sendable {
    static let maxSkip: UInt32 = 1000
    static let maxStoredSkipped = 2000

    var rootKey: Data
    var sendingRatchetPrivate: Data
    var receivingRatchetPublic: Data?
    var sendingChain: Data?
    var receivingChain: Data?
    var sendCount: UInt32 = 0
    var receiveCount: UInt32 = 0
    var previousSendCount: UInt32 = 0
    /// "<base64 dh>|<n>" → message key, for out-of-order messages.
    var skipped: [String: Data] = [:]
    var skippedOrder: [String] = []
    let associatedData: Data
    /// Present until the other side has replied, so every early message can start the session.
    public internal(set) var pendingPreKey: PreKeyHeader?
    public let remoteIdentity: IdentityPublicKey
    /// Opened with the hybrid post-quantum handshake (PQXDH).
    public internal(set) var postQuantum: Bool? = nil
    /// Post-quantum ratchet ("triple ratchet"): set once the other side has shown it speaks it.
    /// From then on every chain carries our current ML-KEM public key, and each DH ratchet
    /// step also mixes a fresh ML-KEM shared secret into the root key.
    public internal(set) var peerPqRatchet: Bool? = nil
    /// Our ML-KEM key for the current sending chain (seed) and its public key.
    var sendingKemSeed: Data? = nil
    var sendingKemPublic: Data? = nil
    /// Ciphertext encapsulated to the other side's key, sent with every message of this chain.
    var sendingKemCiphertext: Data? = nil

    // MARK: Setup

    /// Initiator (sender of the first message), after X3DH.
    static func initiator(sharedKey: Data, remoteSignedPreKey: Data, ad: Data, preKey: PreKeyHeader, remoteIdentity: IdentityPublicKey) throws -> RatchetSession {
        let ratchet = Curve25519.KeyAgreement.PrivateKey()
        let (root, chain) = kdfRoot(sharedKey, try dh(ratchet, remoteSignedPreKey))
        return RatchetSession(
            rootKey: root,
            sendingRatchetPrivate: ratchet.rawRepresentation,
            receivingRatchetPublic: remoteSignedPreKey,
            sendingChain: chain,
            associatedData: ad,
            pendingPreKey: preKey,
            remoteIdentity: remoteIdentity
        )
    }

    /// Responder, after X3DH; the signed prekey is the first ratchet key.
    static func responder(sharedKey: Data, signedPreKey: PreKeyPair, ad: Data, remoteIdentity: IdentityPublicKey) -> RatchetSession {
        RatchetSession(
            rootKey: sharedKey,
            sendingRatchetPrivate: signedPreKey.privateKey,
            associatedData: ad,
            pendingPreKey: nil,
            remoteIdentity: remoteIdentity
        )
    }

    // MARK: Encrypt / decrypt

    mutating func encrypt(_ plaintext: Data) throws -> RatchetMessage {
        guard let chain = sendingChain else { throw NuvenCryptoError.unknownSession }
        let (nextChain, messageKey) = Self.kdfChain(chain)
        sendingChain = nextChain
        let pq = peerPqRatchet == true && KEM.isAvailable
        if pq, sendingKemSeed == nil {
            // First message of this chain since we learned the other side speaks the PQ ratchet.
            let seed = KEM.newSeed()
            sendingKemPublic = try KEM.publicKey(seed: seed)
            sendingKemSeed = seed
        }
        let header = RatchetHeader(
            dh: try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: sendingRatchetPrivate).publicKey.rawRepresentation,
            previousChainLength: previousSendCount,
            messageNumber: sendCount,
            kemPublic: pq ? sendingKemPublic : nil,
            kemCiphertext: pq ? sendingKemCiphertext : nil
        )
        sendCount += 1
        let ct = try AEAD.seal(plaintext, messageKey: messageKey, ad: associatedData + header.encoded)
        return RatchetMessage(header: header.encoded, ciphertext: ct)
    }

    mutating func decrypt(_ message: RatchetMessage) throws -> Data {
        let header = try RatchetHeader(encoded: message.header)
        let ad = associatedData + message.header

        let skipKey = Self.skipId(header.dh, header.messageNumber)
        if let mk = skipped[skipKey] {
            let plain = try AEAD.open(message.ciphertext, messageKey: mk, ad: ad)
            skipped[skipKey] = nil
            skippedOrder.removeAll { $0 == skipKey }
            return plain
        }

        if header.dh != receivingRatchetPublic {
            try skipMessages(until: header.previousChainLength)
            try ratchetStep(header)
        }
        try skipMessages(until: header.messageNumber)
        guard let chain = receivingChain else { throw NuvenCryptoError.invalidMessage }
        let (nextChain, mk) = Self.kdfChain(chain)
        receivingChain = nextChain
        receiveCount += 1
        let plain = try AEAD.open(message.ciphertext, messageKey: mk, ad: ad)
        // The other side has our reply-capable state now; stop attaching the prekey header.
        pendingPreKey = nil
        return plain
    }

    // MARK: Internals

    private mutating func skipMessages(until n: UInt32) throws {
        guard let chain0 = receivingChain, let remote = receivingRatchetPublic else { return }
        guard n >= receiveCount else { return }
        guard n - receiveCount <= Self.maxSkip else { throw NuvenCryptoError.tooManySkippedMessages }
        var chain = chain0
        while receiveCount < n {
            let (next, mk) = Self.kdfChain(chain)
            let id = Self.skipId(remote, receiveCount)
            skipped[id] = mk
            skippedOrder.append(id)
            chain = next
            receiveCount += 1
        }
        receivingChain = chain
        while skippedOrder.count > Self.maxStoredSkipped {
            skipped[skippedOrder.removeFirst()] = nil
        }
    }

    private mutating func ratchetStep(_ header: RatchetHeader) throws {
        let remoteDH = header.dh
        previousSendCount = sendCount
        sendCount = 0
        receiveCount = 0
        receivingRatchetPublic = remoteDH

        // Their new chain may carry a secret encapsulated to the key of our last chain.
        var incoming: Data?
        if let ct = header.kemCiphertext {
            guard let seed = sendingKemSeed else { throw NuvenCryptoError.invalidMessage }
            incoming = try KEM.decapsulate(seed: seed, ciphertext: ct)
        }
        let current = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: sendingRatchetPrivate)
        (rootKey, receivingChain) = Self.kdfRoot(rootKey, try dh(current, remoteDH), kemSecret: incoming)

        // Our new chain: fresh DH key, fresh ML-KEM key, and a secret for their advertised key.
        let next = Curve25519.KeyAgreement.PrivateKey()
        sendingRatchetPrivate = next.rawRepresentation
        sendingKemSeed = nil
        sendingKemPublic = nil
        sendingKemCiphertext = nil
        var outgoing: Data?
        if let theirKey = header.kemPublic, KEM.isAvailable {
            let (ct, secret) = try KEM.encapsulate(theirKey)
            sendingKemCiphertext = ct
            outgoing = secret
            // A header with a KEM key proves the other side reads PQ headers too.
            peerPqRatchet = true
        }
        (rootKey, sendingChain) = Self.kdfRoot(rootKey, try dh(next, remoteDH), kemSecret: outgoing)
    }

    /// Root KDF. With a post-quantum secret both go in, under a separate label.
    static func kdfRoot(_ rootKey: Data, _ dhOut: Data, kemSecret: Data? = nil) -> (Data, Data) {
        let out = kemSecret.map { KDF.hkdf(dhOut + $0, salt: rootKey, info: "Nuven-Ratchet-PQ-v1", count: 64) }
            ?? KDF.hkdf(dhOut, salt: rootKey, info: "Nuven-Ratchet-v1", count: 64)
        return (Data(out.prefix(32)), Data(out.suffix(32)))
    }

    static func kdfChain(_ chainKey: Data) -> (next: Data, messageKey: Data) {
        (KDF.hmac(chainKey, Data([0x02])), KDF.hmac(chainKey, Data([0x01])))
    }

    private static func skipId(_ dh: Data, _ n: UInt32) -> String { "\(dh.base64EncodedString())|\(n)" }
}
