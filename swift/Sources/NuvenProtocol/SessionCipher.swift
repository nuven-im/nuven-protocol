import Foundation

/// The single type the app uses for end-to-end encryption.
/// Ties X3DH, the Double Ratchet and the sealed-sender layer together.
public enum SessionCipher {
    /// Starts a session with a remote device from its prekey bundle.
    public static func startSession(identity: IdentityKeyPair, bundle: PreKeyBundle, requirePostQuantum: Bool = false) throws -> RatchetSession {
        let (sk, header) = try X3DH.initiate(identity: identity, bundle: bundle, requirePostQuantum: requirePostQuantum)
        var session = try RatchetSession.initiator(
            sharedKey: sk,
            remoteSignedPreKey: bundle.signedPreKey,
            ad: X3DH.associatedData(initiator: identity.publicKey, responder: bundle.identity),
            preKey: header,
            remoteIdentity: bundle.identity
        )
        session.postQuantum = header.isPostQuantum
        return session
    }

    /// Encrypts and seals `plaintext` for one remote device. Mutates the session.
    public static func encrypt(
        _ plaintext: Data,
        session: inout RatchetSession,
        identity: IdentityKeyPair,
        senderContactId: String,
        senderDeviceId: String
    ) throws -> Data {
        let msg = try session.encrypt(plaintext)
        let payload = SealedPayload(
            senderContactId: senderContactId,
            senderDeviceId: senderDeviceId,
            senderIdentity: identity.publicKey.combined,
            preKey: session.pendingPreKey,
            header: msg.header,
            body: msg.ciphertext,
            // Only advertised where this system can do ML-KEM (iOS 26+).
            pqRatchet: KEM.isAvailable ? true : nil
        )
        return try SealedBox.seal(payload, to: session.remoteIdentity)
    }

    /// Removes the outer seal (no session needed) to learn who the message is from.
    public static func unseal(_ envelope: Data, identity: IdentityKeyPair) throws -> SealedPayload {
        try SealedBox.open(envelope, identity: identity)
    }

    /// Decrypts an unsealed payload. If `session` is nil (or the payload starts a new
    /// session) X3DH is run with our prekeys. Returns the plaintext and the updated session;
    /// persist the session only after this returns.
    public static func decrypt(
        _ payload: SealedPayload,
        session existing: RatchetSession?,
        identity: IdentityKeyPair,
        signedPreKey: (Int) -> PreKeyPair?,
        oneTimePreKey: (Int) -> PreKeyPair?,
        kemPreKey: (Int) -> KemPreKeyPair? = { _ in nil }
    ) throws -> (plaintext: Data, session: RatchetSession, usedOneTimePreKeyId: Int?, usedKemPreKeyId: Int?) {
        let senderIdentity = try IdentityPublicKey(combined: payload.senderIdentity)
        let message = RatchetMessage(header: payload.header, ciphertext: payload.body)

        // Existing session with the same identity: try it first.
        if var session = existing, session.remoteIdentity == senderIdentity {
            if let plain = try? session.decrypt(message) {
                if payload.pqRatchet == true, KEM.isAvailable { session.peerPqRatchet = true }
                return (plain, session, nil, nil)
            }
        }

        guard let pre = payload.preKey else { throw NuvenCryptoError.unknownSession }
        guard let spk = signedPreKey(pre.signedPreKeyId) else { throw NuvenCryptoError.missingPreKey }
        var opk: PreKeyPair?
        if let id = pre.oneTimePreKeyId {
            guard let found = oneTimePreKey(id) else { throw NuvenCryptoError.missingPreKey }
            opk = found
        }
        var kpk: KemPreKeyPair?
        if pre.kemCiphertext != nil {
            guard let id = pre.kemPreKeyId else { throw NuvenCryptoError.invalidMessage }
            guard let found = kemPreKey(id) else { throw NuvenCryptoError.missingPreKey }
            kpk = found
        }
        let sk = try X3DH.respond(
            identity: identity, signedPreKey: spk, oneTimePreKey: opk, senderIdentity: senderIdentity, header: pre, kemPreKey: kpk
        )
        var session = RatchetSession.responder(
            sharedKey: sk,
            signedPreKey: spk,
            ad: X3DH.associatedData(initiator: senderIdentity, responder: identity.publicKey),
            remoteIdentity: senderIdentity
        )
        session.postQuantum = pre.isPostQuantum
        let plain = try session.decrypt(message)
        if payload.pqRatchet == true, KEM.isAvailable { session.peerPqRatchet = true }
        return (plain, session, opk?.id, kpk?.id)
    }
}
