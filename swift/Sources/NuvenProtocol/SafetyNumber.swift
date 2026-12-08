import CryptoKit
import Foundation

/// 60-digit safety number (12 groups of 5) both people see identically, Signal-style.
public enum SafetyNumber {
    public static func compute(_ a: IdentityPublicKey, _ b: IdentityPublicKey) -> [String] {
        let fa = fingerprint(a), fb = fingerprint(b)
        let (first, second) = fa.lexicographicallyPrecedes(fb) ? (fa, fb) : (fb, fa)
        return chunks(first) + chunks(second)
    }

    private static func fingerprint(_ key: IdentityPublicKey) -> Data {
        var hash = Data("Nuven-Safety-v1".utf8) + key.combined
        for _ in 0..<5200 { hash = Data(SHA512.hash(data: hash + key.combined)) }
        return Data(hash.prefix(30))
    }

    private static func chunks(_ data: Data) -> [String] {
        stride(from: 0, to: 30, by: 5).map { i in
            let v = data[data.startIndex + i..<data.startIndex + i + 5].reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
            return String(format: "%05llu", v % 100_000)
        }
    }

    /// Payload for the verification QR code.
    public static func qrPayload(own: IdentityPublicKey, other: IdentityPublicKey) -> String {
        "nuven-safety:" + compute(own, other).joined()
    }
}
