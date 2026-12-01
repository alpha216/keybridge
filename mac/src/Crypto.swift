import CryptoKit
import Foundation

// Must stay byte-for-byte compatible with windows/src/Crypto.cs.
enum KBCrypto {
    static func normalize(_ code: String) -> String {
        String(code.uppercased().filter { ("A"..."Z").contains($0) || ("2"..."7").contains($0) })
    }

    static func psk(_ code: String) -> Data {
        Data(SHA256.hash(data: Data(("keybridge-psk-v1" + normalize(code)).utf8)))
    }

    static func hmac(_ key: Data, _ data: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: data, using: SymmetricKey(data: key)))
    }

    static func derive(psk: Data, zHash: Data, clientHello: Data, serverHello: Data) -> (client: Data, server: Data) {
        let th = Data(SHA256.hash(data: clientHello + serverHello))
        let prk = hmac(psk, zHash + th)
        return (hmac(prk, Data("client".utf8) + Data([1])), hmac(prk, Data("server".utf8) + Data([1])))
    }

    static func nonce(_ counter: UInt64) -> Data {
        var d = Data(count: 4)
        for shift in stride(from: 56, through: 0, by: -8) { d.append(UInt8((counter >> UInt64(shift)) & 0xFF)) }
        return d
    }

    static func seal(_ key: Data, _ counter: UInt64, _ plain: Data) throws -> Data {
        let box = try AES.GCM.seal(plain, using: SymmetricKey(data: key), nonce: AES.GCM.Nonce(data: nonce(counter)))
        return box.ciphertext + box.tag
    }

    static func open(_ key: Data, _ counter: UInt64, _ sealed: Data) throws -> Data {
        guard sealed.count >= 16 else { throw CocoaError(.coderInvalidValue) }
        let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce(counter)),
                                        ciphertext: Data(sealed.dropLast(16)), tag: Data(sealed.suffix(16)))
        return try AES.GCM.open(box, using: SymmetricKey(data: key))
    }

    static func newCode() -> String {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        return String((0..<20).map { _ in alphabet.randomElement()! })   // system CSPRNG, 100 bits
    }

    static func pretty(_ code: String) -> String {
        let c = Array(code)
        return stride(from: 0, to: c.count, by: 5).map { String(c[$0..<min($0 + 5, c.count)]) }.joined(separator: "-")
    }

    // Vector produced by the Windows implementation's tests.
    static func selfTest() -> Bool {
        func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }
        let k = derive(psk: psk("abcde-fghij-klmno-pqrst"), zHash: Data(SHA256.hash(data: Data(count: 32))),
                       clientHello: Data("hello-c".utf8), serverHello: Data("hello-s".utf8))
        guard let sealed = try? seal(k.client, 258, Data("keybridge".utf8)),
              let opened = try? open(k.client, 258, sealed) else { return false }
        return hex(k.client) == "8485ea499a3f66616c86811e50c229e1e8eaec47cb37bbc07addd89a7dd06726"
            && hex(k.server) == "510461aa2d0302ad6540ab2a0e3f02b53e6e12a9e0d5eee1f2d0d1438810b235"
            && hex(sealed) == "43937a157b469aa7928cca1b67122c8bf859da59371fdc3026"
            && opened == Data("keybridge".utf8)
    }
}
