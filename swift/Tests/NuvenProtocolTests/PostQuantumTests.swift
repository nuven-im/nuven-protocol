import Foundation
import Testing
@testable import NuvenProtocol

/// Hybrid X25519 + ML-KEM-1024 handshake (PQXDH): same behaviour as the web app's tests, plus
/// cross-platform fixtures (NUVEN_FIXTURE_IN: a web envelope to open; NUVEN_FIXTURE_OUT: an
/// envelope for the web tests to open).
@Suite struct PostQuantumTests {
    private struct Bob {
        let identity = IdentityKeyPair.generate()
        let signed: SignedPreKey
        let oneTime = PreKeyPair.generate(id: 1000)
        let kem: SignedKemPreKey?

        init(withKem: Bool) throws {
            signed = try SignedPreKey.generate(id: 1, identity: identity)
            kem = withKem ? try SignedKemPreKey.generate(id: 5000, identity: identity) : nil
        }

        var bundle: PreKeyBundle {
            PreKeyBundle(
                deviceId: "b", registrationId: 1, identity: identity.publicKey,
                signedPreKeyId: signed.pair.id, signedPreKey: signed.pair.publicKey, signedPreKeySignature: signed.signature,
                oneTimePreKeyId: oneTime.id, oneTimePreKey: oneTime.publicKey,
                kemPreKeyId: kem?.pair.id, kemPreKey: kem?.publicKey, kemPreKeySignature: kem?.signature
            )
        }

        func open(_ envelope: Data) throws -> (Data, RatchetSession, Int?) {
            let payload = try SessionCipher.unseal(envelope, identity: identity)
            let out = try SessionCipher.decrypt(
                payload, session: nil, identity: identity,
                signedPreKey: { $0 == signed.pair.id ? signed.pair : nil },
                oneTimePreKey: { $0 == oneTime.id ? oneTime : nil },
                kemPreKey: { id in kem.flatMap { $0.pair.id == id ? $0.pair : nil } }
            )
            return (out.plaintext, out.session, out.usedKemPreKeyId)
        }
    }

    @Test func hybridWhenBundleHasKemKey() throws {
        let alice = IdentityKeyPair.generate()
        let bob = try Bob(withKem: true)
        var session = try SessionCipher.startSession(identity: alice, bundle: bob.bundle)
        #expect(session.postQuantum == true)
        #expect(session.pendingPreKey?.kemCiphertext?.count == 1568)
        let envelope = try SessionCipher.encrypt(Data("merhaba".utf8), session: &session, identity: alice, senderContactId: "a", senderDeviceId: "a1")
        let (plain, bobSession, usedKem) = try bob.open(envelope)
        #expect(String(decoding: plain, as: UTF8.self) == "merhaba")
        #expect(bobSession.postQuantum == true)
        #expect(usedKem == 5000)
    }

    @Test func classicForOlderDevices() throws {
        let alice = IdentityKeyPair.generate()
        let bob = try Bob(withKem: false)
        var session = try SessionCipher.startSession(identity: alice, bundle: bob.bundle)
        #expect(session.postQuantum == false)
        let envelope = try SessionCipher.encrypt(Data("x".utf8), session: &session, identity: alice, senderContactId: "a", senderDeviceId: "a1")
        #expect(try bob.open(envelope).0 == Data("x".utf8))
    }

    @Test func refusesDowngrade() throws {
        let bob = try Bob(withKem: false)
        #expect(throws: NuvenCryptoError.postQuantumRequired) {
            try SessionCipher.startSession(identity: .generate(), bundle: bob.bundle, requirePostQuantum: true)
        }
    }

    @Test func rejectsUnsignedKemKey() throws {
        let bob = try Bob(withKem: true)
        let forged = try SignedKemPreKey.generate(id: 5000, identity: .generate())
        let b = bob.bundle
        let bad = PreKeyBundle(
            deviceId: b.deviceId, registrationId: 1, identity: b.identity,
            signedPreKeyId: b.signedPreKeyId, signedPreKey: b.signedPreKey, signedPreKeySignature: b.signedPreKeySignature,
            oneTimePreKeyId: b.oneTimePreKeyId, oneTimePreKey: b.oneTimePreKey,
            kemPreKeyId: 5000, kemPreKey: forged.publicKey, kemPreKeySignature: forged.signature
        )
        #expect(throws: NuvenCryptoError.invalidSignature) {
            try SessionCipher.startSession(identity: .generate(), bundle: bad)
        }
    }

    // MARK: Cross-platform fixtures

    private struct Fixture: Codable {
        struct Identity: Codable { let signingPrivate: Data; let agreementPrivate: Data }
        struct EC: Codable { let id: Int; let privateKey: Data }
        struct Kem: Codable { let id: Int; let seed: Data }
        let bob: Identity
        let signedPreKey: EC
        let oneTimePreKey: EC
        let kemPreKey: Kem
        let kemPublicKey: Data?
        let envelope: Data
        let plaintext: String
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["NUVEN_FIXTURE_IN"] != nil))
    func opensWebEnvelope() throws {
        let path = ProcessInfo.processInfo.environment["NUVEN_FIXTURE_IN"]!
        let f = try JSONDecoder().decode(Fixture.self, from: Data(contentsOf: URL(fileURLWithPath: path)))
        // Same seed → same ML-KEM public key on both platforms.
        if let pub = f.kemPublicKey { #expect(try KEM.publicKey(seed: f.kemPreKey.seed) == pub) }
        let bob = IdentityKeyPair(signingPrivate: f.bob.signingPrivate, agreementPrivate: f.bob.agreementPrivate)
        let payload = try SessionCipher.unseal(f.envelope, identity: bob)
        let out = try SessionCipher.decrypt(
            payload, session: nil, identity: bob,
            signedPreKey: { _ in PreKeyPair(id: f.signedPreKey.id, privateKey: f.signedPreKey.privateKey) },
            oneTimePreKey: { _ in PreKeyPair(id: f.oneTimePreKey.id, privateKey: f.oneTimePreKey.privateKey) },
            kemPreKey: { _ in KemPreKeyPair(id: f.kemPreKey.id, seed: f.kemPreKey.seed) }
        )
        #expect(String(decoding: out.plaintext, as: UTF8.self) == f.plaintext)
        #expect(out.session.postQuantum == true)
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["NUVEN_FIXTURE_OUT"] != nil))
    func writesEnvelopeForWeb() throws {
        let alice = IdentityKeyPair.generate()
        let bob = try Bob(withKem: true)
        var session = try SessionCipher.startSession(identity: alice, bundle: bob.bundle)
        let text = "iOS → web, kuantuma dayanıklı"
        let envelope = try SessionCipher.encrypt(Data(text.utf8), session: &session, identity: alice, senderContactId: "a", senderDeviceId: "a1")
        let f = Fixture(
            bob: .init(signingPrivate: bob.identity.signingPrivate, agreementPrivate: bob.identity.agreementPrivate),
            signedPreKey: .init(id: bob.signed.pair.id, privateKey: bob.signed.pair.privateKey),
            oneTimePreKey: .init(id: bob.oneTime.id, privateKey: bob.oneTime.privateKey),
            kemPreKey: .init(id: bob.kem!.pair.id, seed: bob.kem!.pair.seed),
            kemPublicKey: bob.kem!.publicKey,
            envelope: envelope,
            plaintext: text
        )
        let path = ProcessInfo.processInfo.environment["NUVEN_FIXTURE_OUT"]!
        try JSONEncoder().encode(f).write(to: URL(fileURLWithPath: path))
    }
}
