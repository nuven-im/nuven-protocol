import CryptoKit
import Foundation
import Testing
@testable import NuvenProtocol

/// A device as the tests model it: identity + prekeys + sessions per remote device.
private final class TestDevice {
    let id: String
    let contactId: String
    let identity = IdentityKeyPair.generate()
    let signed: SignedPreKey
    var oneTime: [Int: PreKeyPair] = [:]
    var sessions: [String: RatchetSession] = [:]

    init(id: String, contactId: String) {
        self.id = id
        self.contactId = contactId
        signed = try! SignedPreKey.generate(id: 1, identity: identity)
        for i in 100..<105 { oneTime[i] = .generate(id: i) }
    }

    func bundle(takeOneTime: Bool = true) -> PreKeyBundle {
        let opk = takeOneTime ? oneTime.keys.sorted().first.flatMap { oneTime[$0] } : nil
        return PreKeyBundle(
            deviceId: id, registrationId: 1, identity: identity.publicKey,
            signedPreKeyId: signed.pair.id, signedPreKey: signed.pair.publicKey, signedPreKeySignature: signed.signature,
            oneTimePreKeyId: opk?.id, oneTimePreKey: opk?.publicKey
        )
    }

    func send(_ text: String, to other: TestDevice) throws -> Data {
        if sessions[other.id] == nil {
            sessions[other.id] = try SessionCipher.startSession(identity: identity, bundle: other.bundle())
        }
        return try SessionCipher.encrypt(Data(text.utf8), session: &sessions[other.id]!, identity: identity, senderContactId: contactId, senderDeviceId: id)
    }

    func receive(_ envelope: Data) throws -> String {
        let payload = try SessionCipher.unseal(envelope, identity: identity)
        let r = try SessionCipher.decrypt(
            payload, session: sessions[payload.senderDeviceId], identity: identity,
            signedPreKey: { $0 == self.signed.pair.id ? self.signed.pair : nil },
            oneTimePreKey: { self.oneTime[$0] }
        )
        sessions[payload.senderDeviceId] = r.session
        if let used = r.usedOneTimePreKeyId { oneTime[used] = nil }
        return String(decoding: r.plaintext, as: UTF8.self)
    }
}

@Suite struct SessionCipherTests {
    @Test func conversationRoundTrip() throws {
        let alice = TestDevice(id: "a", contactId: "ALICE"), bob = TestDevice(id: "b", contactId: "BOB")
        #expect(try bob.receive(try alice.send("merhaba", to: bob)) == "merhaba")
        #expect(try bob.receive(try alice.send("ikinci", to: bob)) == "ikinci")
        #expect(try alice.receive(try bob.send("selam", to: alice)) == "selam")
        #expect(try bob.receive(try alice.send("üçüncü 🔐", to: bob)) == "üçüncü 🔐")
        #expect(bob.oneTime.count == 4) // exactly one one-time prekey consumed
        #expect(alice.sessions["b"]!.pendingPreKey == nil) // reply received → no more prekey header
    }

    @Test func outOfOrderAndLongChains() throws {
        let alice = TestDevice(id: "a", contactId: "ALICE"), bob = TestDevice(id: "b", contactId: "BOB")
        let msgs = try (0..<30).map { try alice.send("m\($0)", to: bob) }
        // Deliver shuffled; every message must still decrypt exactly once.
        var received = Set<String>()
        for m in msgs.shuffled() { received.insert(try bob.receive(m)) }
        #expect(received == Set((0..<30).map { "m\($0)" }))
        // Ping-pong across many ratchet steps.
        for i in 0..<20 {
            #expect(try alice.receive(try bob.send("b\(i)", to: alice)) == "b\(i)")
            #expect(try bob.receive(try alice.send("a\(i)", to: bob)) == "a\(i)")
        }
    }

    @Test func replayAndTamperingAreRejected() throws {
        let alice = TestDevice(id: "a", contactId: "ALICE"), bob = TestDevice(id: "b", contactId: "BOB")
        let first = try alice.send("bir kez", to: bob)
        _ = try bob.receive(first)
        let second = try alice.send("iki", to: bob)
        _ = try bob.receive(second)
        #expect(throws: (any Error).self) { try bob.receive(second) } // replay of a used key

        var tampered = try alice.send("değiştirme", to: bob)
        tampered[tampered.count - 1] ^= 0x01
        #expect(throws: (any Error).self) { try bob.receive(tampered) }
    }

    @Test func sealedEnvelopeHidesSender() throws {
        let alice = TestDevice(id: "a", contactId: "ALICE"), bob = TestDevice(id: "b", contactId: "BOB")
        let eve = TestDevice(id: "e", contactId: "EVE")
        let envelope = try alice.send("gizli", to: bob)
        #expect(envelope.range(of: Data("ALICE".utf8)) == nil)
        #expect(envelope.range(of: alice.identity.publicKey.signing) == nil)
        #expect(throws: (any Error).self) { try SessionCipher.unseal(envelope, identity: eve.identity) }
    }

    @Test func forgedSignedPreKeyIsRejected() throws {
        let alice = TestDevice(id: "a", contactId: "ALICE"), bob = TestDevice(id: "b", contactId: "BOB")
        let good = bob.bundle()
        let forged = PreKeyBundle(
            deviceId: good.deviceId, registrationId: 1, identity: good.identity,
            signedPreKeyId: 1, signedPreKey: PreKeyPair.generate(id: 1).publicKey, signedPreKeySignature: good.signedPreKeySignature,
            oneTimePreKeyId: nil, oneTimePreKey: nil
        )
        #expect(throws: NuvenCryptoError.invalidSignature) {
            try SessionCipher.startSession(identity: alice.identity, bundle: forged)
        }
    }

    @Test func sessionsSurviveCodableRoundTrip() throws {
        let alice = TestDevice(id: "a", contactId: "ALICE"), bob = TestDevice(id: "b", contactId: "BOB")
        _ = try bob.receive(try alice.send("1", to: bob))
        alice.sessions["b"] = try JSONDecoder().decode(RatchetSession.self, from: JSONEncoder().encode(alice.sessions["b"]!))
        bob.sessions["a"] = try JSONDecoder().decode(RatchetSession.self, from: JSONEncoder().encode(bob.sessions["a"]!))
        #expect(try bob.receive(try alice.send("2", to: bob)) == "2")
        #expect(try alice.receive(try bob.send("3", to: alice)) == "3")
    }

    @Test func safetyNumbersMatchOnBothSides() {
        let a = IdentityKeyPair.generate().publicKey, b = IdentityKeyPair.generate().publicKey
        let ab = SafetyNumber.compute(a, b)
        #expect(ab == SafetyNumber.compute(b, a))
        #expect(ab.count == 12 && ab.allSatisfy { $0.count == 5 })
        #expect(ab != SafetyNumber.compute(a, IdentityKeyPair.generate().publicKey))
    }
}

@Suite struct AttachmentCipherTests {
    @Test func roundTripAndIntegrity() throws {
        let file = Data((0..<200_000).map { UInt8($0 % 251) })
        let enc = try AttachmentCipher.encrypt(file)
        #expect(enc.ciphertext != file && enc.ciphertext.count == file.count + 28)
        #expect(try AttachmentCipher.decrypt(enc.ciphertext, key: enc.key, digest: enc.digest) == file)

        var swapped = enc.ciphertext
        swapped[100] ^= 0xFF
        #expect(throws: NuvenCryptoError.decryptionFailed) { try AttachmentCipher.decrypt(swapped, key: enc.key, digest: enc.digest) }
        let other = try AttachmentCipher.encrypt(file)
        #expect(other.key != enc.key) // fresh key per file
        #expect(throws: NuvenCryptoError.decryptionFailed) { try AttachmentCipher.decrypt(enc.ciphertext, key: other.key, digest: enc.digest) }
    }
}
