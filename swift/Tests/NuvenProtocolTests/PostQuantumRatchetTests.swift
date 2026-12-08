import Foundation
import Testing
@testable import NuvenProtocol

/// The post-quantum ratchet: same scenarios as the web app's pq-ratchet tests.
@Suite struct PostQuantumRatchetTests {
    final class Party {
        let name: String
        let identity = IdentityKeyPair.generate()
        let signed: SignedPreKey
        let kem: SignedKemPreKey
        var session: RatchetSession?
        let legacy: Bool

        init(_ name: String, legacy: Bool = false) throws {
            self.name = name
            self.legacy = legacy
            signed = try SignedPreKey.generate(id: 1, identity: identity)
            kem = try SignedKemPreKey.generate(id: 5000, identity: identity)
        }

        func connect(to b: Party) throws {
            session = try SessionCipher.startSession(identity: identity, bundle: PreKeyBundle(
                deviceId: b.name, registrationId: 1, identity: b.identity.publicKey,
                signedPreKeyId: 1, signedPreKey: b.signed.pair.publicKey, signedPreKeySignature: b.signed.signature,
                oneTimePreKeyId: nil, oneTimePreKey: nil,
                kemPreKeyId: 5000, kemPreKey: b.kem.publicKey, kemPreKeySignature: b.kem.signature
            ))
        }

        func send(_ text: String) throws -> Data {
            try SessionCipher.encrypt(Data(text.utf8), session: &session!, identity: identity, senderContactId: name, senderDeviceId: name)
        }

        func receive(_ envelope: Data, from: Party) throws -> (text: String, headerBytes: Int) {
            var payload = try SessionCipher.unseal(envelope, identity: identity)
            if from.legacy { payload.pqRatchet = nil }
            var r = try SessionCipher.decrypt(payload, session: session, identity: identity,
                                              signedPreKey: { _ in self.signed.pair }, oneTimePreKey: { _ in nil },
                                              kemPreKey: { _ in self.kem.pair })
            if legacy { r.session.peerPqRatchet = nil }
            session = r.session
            return (String(decoding: r.plaintext, as: UTF8.self), payload.header.count)
        }
    }

    @Test func switchesOnAfterFirstRoundTrip() throws {
        let a = try Party("a"), b = try Party("b")
        try a.connect(to: b)
        var sizes: [Int] = []
        for i in 0..<6 {
            let (from, to) = i % 2 == 0 ? (a, b) : (b, a)
            let got = try to.receive(try from.send("m\(i)"), from: from)
            #expect(got.text == "m\(i)")
            sizes.append(got.headerBytes)
        }
        #expect(sizes[0] == 40)
        #expect(sizes[1] == 40 + 1 + 1568)
        #expect(sizes.dropFirst(2).allSatisfy { $0 == 40 + 1 + 1568 * 2 })
    }

    @Test func outOfOrderInPqChain() throws {
        let a = try Party("a"), b = try Party("b")
        try a.connect(to: b)
        _ = try b.receive(try a.send("hi"), from: a)
        _ = try a.receive(try b.send("hey"), from: b)
        let batch = try ["x1", "x2", "x3"].map { try a.send($0) }
        #expect(try b.receive(batch[2], from: a).text == "x3")
        #expect(try b.receive(batch[0], from: a).text == "x1")
        #expect(try b.receive(batch[1], from: a).text == "x2")
        #expect(try a.receive(try b.send("y"), from: b).text == "y")
        #expect(try b.receive(try a.send("z"), from: a).text == "z")
    }

    @Test func legacyPeerGetsClassicHeaders() throws {
        let a = try Party("a"), old = try Party("old", legacy: true)
        try a.connect(to: old)
        for i in 0..<6 {
            let (from, to) = i % 2 == 0 ? (a, old) : (old, a)
            let got = try to.receive(try from.send("m\(i)"), from: from)
            #expect(got.text == "m\(i)")
            #expect(got.headerBytes == 40)
        }
    }
}
