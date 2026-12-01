import CryptoKit
import Foundation
import Network

enum Msg {
    static let hello: UInt8 = 1, helloOk: UInt8 = 2, enter: UInt8 = 3, leave: UInt8 = 4, move: UInt8 = 5
    static let button: UInt8 = 6, wheel: UInt8 = 7, key: UInt8 = 8, clip: UInt8 = 9
    static let ping: UInt8 = 10, pong: UInt8 = 11, ret: UInt8 = 12
    static let fileHello: UInt8 = 13, fileOk: UInt8 = 14
    static let touchReady: UInt8 = 15, touch: UInt8 = 16
    static let media: UInt8 = 17, mediaReady: UInt8 = 18
    static let fileOffer: UInt8 = 20, fileEntry: UInt8 = 21, fileData: UInt8 = 22, fileEnd: UInt8 = 23
    static let fileAbort: UInt8 = 24, fileStop: UInt8 = 25
    static let version: UInt8 = 1
    static let canShareFiles: UInt8 = 1       // capability bit in helloOk

    static func u16(_ v: Int) -> [UInt8] { [UInt8((v >> 8) & 0xFF), UInt8(v & 0xFF)] }
    static func u32(_ v: UInt32) -> [UInt8] { u16(Int(v >> 16)) + u16(Int(v & 0xFFFF)) }
    static func u64(_ v: UInt64) -> [UInt8] { u32(UInt32(v >> 32)) + u32(UInt32(v & 0xFFFF_FFFF)) }
    static func i16(_ v: Int) -> [UInt8] { u16(max(-32768, min(32767, v)) & 0xFFFF) }
}

// One connected Windows PC. Everything runs on the main queue.
final class Peer {
    private static let helloLength = 4 + 65 + 16
    private static let maxFrame = 2 * 1024 * 1024
    private let connection: NWConnection
    private let code: String
    private var buffer = Data()
    private var keys: (client: Data, server: Data)?
    private var rx: UInt64 = 0
    private var tx: UInt64 = 0
    private(set) var ready = false
    private(set) var name = ""
    private(set) var lastReceived = Date()
    private var closed = false
    private var handedOver = false
    // Ties a file connection to this one.
    let token = Data((0..<16).map { _ in UInt8.random(in: 0...255) })

    var onFiles: ((Data, FileChannel) -> Bool)?
    var onReady: (() -> Void)?
    var onMessage: ((UInt8, Data) -> Void)?
    var onClose: (() -> Void)?

    init(_ connection: NWConnection, code: String) {
        self.connection = connection
        self.code = code
    }

    func start() {
        connection.stateUpdateHandler = { [weak self] state in
            switch state {
            case .failed, .cancelled: self?.close()
            default: break
            }
        }
        connection.start(queue: .main)
        receive()
        DispatchQueue.main.asyncAfter(deadline: .now() + 5) { [weak self] in
            if let self = self, !self.ready, !self.handedOver { self.close() }
        }
    }

    func close() {
        if closed { return }
        closed = true
        ready = false
        connection.cancel()
        onClose?()
    }

    private func receive() {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, done, error in
            guard let self = self, !self.closed, !self.handedOver else { return }
            if let data = data {
                self.buffer.append(data)
                do { try self.process() } catch { self.close(); return }
            }
            if self.handedOver { return }
            if done || error != nil { self.close() } else { self.receive() }
        }
    }

    private func take(_ n: Int) -> Data? {
        guard buffer.count >= n else { return nil }
        let d = Data(buffer.prefix(n))
        buffer = Data(buffer.dropFirst(n))
        return d
    }

    private func process() throws {
        if keys == nil {
            guard let hello = take(Peer.helloLength) else { return }
            try handshake(hello)
        }
        while !closed, !handedOver, let keys = keys, buffer.count >= 4 {
            let h = [UInt8](buffer.prefix(4))
            let length = Int(h[0]) << 24 | Int(h[1]) << 16 | Int(h[2]) << 8 | Int(h[3])
            // Nobody unauthenticated needs more than a short hello.
            guard length >= 17, length <= (ready ? Peer.maxFrame : 1024) else { throw CocoaError(.coderInvalidValue) }
            guard buffer.count >= 4 + length else { return }
            _ = take(4)
            let plain = try KBCrypto.open(keys.client, rx, take(length)!)
            rx += 1
            lastReceived = Date()
            handle(plain[0], Data(plain.dropFirst()))
        }
    }

    private func handshake(_ hello: Data) throws {
        guard hello.prefix(4) == Data("KBR1".utf8) else { throw CocoaError(.coderInvalidValue) }
        let theirs = try P256.KeyAgreement.PublicKey(x963Representation: Data(hello[4..<69]))
        let mine = P256.KeyAgreement.PrivateKey()
        let nonce = Data((0..<16).map { _ in UInt8.random(in: 0...255) })
        let reply = Data("KBR1".utf8) + mine.publicKey.x963Representation + nonce
        let shared = try mine.sharedSecretFromKeyAgreement(with: theirs)
        let zHash = shared.withUnsafeBytes { Data(SHA256.hash(data: Data($0))) }
        keys = KBCrypto.derive(psk: KBCrypto.psk(code), zHash: zHash, clientHello: hello, serverHello: reply)
        connection.send(content: reply, completion: .contentProcessed { _ in })
    }

    private func handle(_ type: UInt8, _ body: Data) {
        if !ready {
            if type == Msg.fileHello, body.count == 17, body[0] == Msg.version, let keys = keys {
                let ch = FileChannel(connection, keys: keys, rx: rx, tx: tx, buffer: buffer)
                handedOver = onFiles?(body.subdata(in: 1..<17), ch) ?? false
                if !handedOver { close() }
                return
            }
            guard type == Msg.hello, body.first == Msg.version else { close(); return }
            name = String(decoding: body.dropFirst(), as: UTF8.self)
            ready = true
            send(Msg.helloOk, [Msg.version, Msg.canShareFiles] + [UInt8](token))
            onReady?()
            return
        }
        onMessage?(type, body)
    }

    func send(_ type: UInt8, _ body: [UInt8] = []) {
        guard ready, let keys = keys, let sealed = try? KBCrypto.seal(keys.server, tx, Data([type] + body)) else { return }
        tx += 1
        connection.send(content: Data(Msg.u32(UInt32(sealed.count))) + sealed, completion: .contentProcessed { _ in })
    }
}

final class Server {
    private var listener: NWListener?
    private var pending: [ObjectIdentifier: Peer] = [:]
    private(set) var peer: Peer?
    private(set) var problem: String?

    var onMessage: ((UInt8, Data) -> Void)?
    var onDisconnect: (() -> Void)?
    var onFiles: ((FileChannel) -> Void)?
    var onChange: (() -> Void)?

    func start(port: UInt16, code: String) {
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        let params = NWParameters(tls: nil, tcp: tcp)
        params.allowLocalEndpointReuse = true
        do {
            let l = try NWListener(using: params, on: NWEndpoint.Port(rawValue: port)!)
            l.stateUpdateHandler = { [weak self] state in
                if case .failed(let e) = state { self?.problem = "포트를 열 수 없음: \(e)"; self?.onChange?() }
            }
            l.newConnectionHandler = { [weak self] c in self?.accept(c, code) }
            l.start(queue: .main)
            listener = l
        } catch {
            problem = "포트를 열 수 없음: \(error)"
        }
    }

    private func accept(_ c: NWConnection, _ code: String) {
        guard pending.count < 4 else { c.cancel(); return }
        let p = Peer(c, code: code)
        let id = ObjectIdentifier(p)
        pending[id] = p
        p.onReady = { [weak self, weak p] in
            guard let self = self, let p = p else { return }
            self.pending[id] = nil
            let old = self.peer
            self.peer = p
            old?.close()
            self.onDisconnect?()      // a fresh connection always starts on the Mac side
            self.onChange?()
        }
        p.onClose = { [weak self, weak p] in
            guard let self = self else { return }
            self.pending[id] = nil
            if let p = p, self.peer === p {
                self.peer = nil
                self.onDisconnect?()
                self.onChange?()
            }
        }
        p.onFiles = { [weak self] token, channel in
            guard let self = self else { return false }
            self.pending[id] = nil
            guard let current = self.peer, current.token == token else { return false }
            self.onFiles?(channel)
            return true
        }
        p.onMessage = { [weak self, weak p] type, body in
            guard let self = self, let p = p, self.peer === p else { return }
            self.onMessage?(type, body)
        }
        p.start()
    }

    func send(_ type: UInt8, _ body: [UInt8] = []) { peer?.send(type, body) }
}
