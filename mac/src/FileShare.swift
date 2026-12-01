import Foundation
import Network

// A second connection that carries only files, so that a large one never delays the pointer.
// Takes over from Peer after the handshake. Decrypting and disk writes stay off the main thread.
final class FileChannel {
    let queue = DispatchQueue(label: "keybridge.files.receive")
    private let connection: NWConnection
    private let keys: (client: Data, server: Data)
    private var buffer: Data
    private var rx: UInt64
    private let lock = NSLock()          // guards tx and closed, and keeps frames in order
    private var tx: UInt64
    private var closed = false

    var onMessage: ((UInt8, Data) -> Void)?      // on queue
    var onClose: (() -> Void)?                   // on main

    init(_ connection: NWConnection, keys: (client: Data, server: Data), rx: UInt64, tx: UInt64, buffer: Data) {
        self.connection = connection
        self.keys = keys
        self.rx = rx
        self.tx = tx
        self.buffer = buffer
    }

    func start() {
        connection.stateUpdateHandler = { [weak self] state in
            switch state {
            case .failed, .cancelled: self?.close()
            default: break
            }
        }
        post(Msg.fileOk, Data())
        queue.async { [weak self] in
            guard let self = self else { return }
            if self.process() { self.receive() } else { self.close() }
        }
    }

    func close() {
        lock.lock()
        let first = !closed
        closed = true
        lock.unlock()
        guard first else { return }
        connection.cancel()
        DispatchQueue.main.async { self.onClose?() }
    }

    private func receive() {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 512 * 1024) { [weak self] data, _, done, error in
            guard let self = self else { return }
            self.queue.async {
                if let data = data { self.buffer.append(data) }
                guard self.process(), !done, error == nil else { self.close(); return }
                self.receive()                   // only now, so a slow disk slows the sender
            }
        }
    }

    private func process() -> Bool {
        while buffer.count >= 4 {
            let h = [UInt8](buffer.prefix(4))
            let length = Int(h[0]) << 24 | Int(h[1]) << 16 | Int(h[2]) << 8 | Int(h[3])
            guard length >= 17, length <= 2 * 1024 * 1024 else { return false }
            guard buffer.count >= 4 + length else { return true }
            let frame = Data(buffer.dropFirst(4).prefix(length))
            buffer = Data(buffer.dropFirst(4 + length))
            guard let plain = try? KBCrypto.open(keys.client, rx, frame) else { return false }
            rx += 1
            onMessage?(plain[plain.startIndex], Data(plain.dropFirst()))
        }
        return true
    }

    private func enqueue(_ type: UInt8, _ body: Data, _ done: @escaping (NWError?) -> Void) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard !closed, let sealed = try? KBCrypto.seal(keys.server, tx, Data([type]) + body) else { return false }
        tx += 1
        connection.send(content: Data(Msg.u32(UInt32(sealed.count))) + sealed, completion: .contentProcessed(done))
        return true
    }

    // Returns at once.
    func post(_ type: UInt8, _ body: Data) { _ = enqueue(type, body) { _ in } }

    // Waits until the network took the data. Never call on the main thread.
    func send(_ type: UInt8, _ body: Data) throws {
        let wait = DispatchSemaphore(value: 0)
        var failure: NWError?
        guard enqueue(type, body, { failure = $0; wait.signal() }) else { throw CocoaError(.fileWriteUnknown) }
        guard wait.wait(timeout: .now() + 60) == .success else { close(); throw CocoaError(.fileWriteUnknown) }
        if let e = failure { throw e }
    }
}

// Sends and receives files over the current FileChannel. Main thread only, except where noted.
final class FileShare {
    enum Outcome { case sent, dropped, lost }        // lost: worth trying again

    private final class Job {
        let id: UInt32
        private let lock = NSLock()
        private var stopped = false
        init(_ id: UInt32) { self.id = id }
        func stop() { lock.lock(); stopped = true; lock.unlock() }
        var isStopped: Bool { lock.lock(); defer { lock.unlock() }; return stopped }
    }

    private let root: URL
    private let work = DispatchQueue(label: "keybridge.files.send")
    private var channel: FileChannel?
    private var job: Job?
    private var nextId: UInt32 = 1
    private var incoming: UInt32?
    private var sendPercent = 0, receivePercent = 0
    private(set) var message: String?

    var onChange: (() -> Void)?
    var onStarted: (() -> Void)?
    var onReceived: (([URL]) -> Void)?

    init(root: URL) {
        self.root = root
        work.async { FileReceiver.clean(root) }
    }

    var available: Bool { channel != nil }
    var busy: Bool { job != nil || incoming != nil }
    var status: String? {
        if job != nil { return "파일 보내는 중 \(sendPercent)%" }
        return incoming != nil ? "파일 받는 중 \(receivePercent)%" : nil
    }

    func attach(_ ch: FileChannel) {
        channel?.close()
        channel = ch
        incoming = nil
        let root = self.root
        let receiver = FileReceiver(root: root)
        var shown = Date.distantPast
        ch.onMessage = { [weak self, weak ch] type, body in          // on ch.queue
            guard let self = self, let ch = ch else { return }
            if type == Msg.fileStop { self.main(ch) { self.stopped(body) }; return }
            do {
                switch try receiver.handle(type, body) {
                case .started:
                    FileReceiver.clean(root)
                    let id = receiver.id
                    self.main(ch) {
                        self.incoming = id; self.receivePercent = 0; self.message = nil
                        self.onStarted?(); self.onChange?()
                    }
                case .finished(let urls):
                    self.main(ch) {
                        self.incoming = nil
                        self.message = "파일 \(urls.count)개를 받았습니다"
                        self.onReceived?(urls); self.onChange?()
                    }
                case .aborted(let reason): self.main(ch) { self.incoming = nil; self.note(reason) }
                case .none:
                    if receiver.total > 0, Date().timeIntervalSince(shown) > 0.2 {
                        shown = Date()
                        let p = Int(receiver.got * 100 / receiver.total)
                        self.main(ch) { if self.incoming != nil { self.receivePercent = p; self.onChange?() } }
                    }
                }
            } catch {
                let reason = (error as? FileProblem)?.reason ?? .badData
                receiver.reset()
                if body.count >= 4 { ch.post(Msg.fileStop, Data(body.prefix(4)) + Data([reason.rawValue])) }
                self.main(ch) { self.incoming = nil; self.note(reason) }
            }
        }
        ch.onClose = { [weak self, weak ch] in
            guard let self = self else { return }
            ch?.queue.async { receiver.reset() }
            if let ch = ch, self.channel === ch { self.detach() }
        }
        ch.start()
        onChange?()
    }

    func detach() {
        let ch = channel
        channel = nil
        incoming = nil
        ch?.close()
        onChange?()
    }

    private func main(_ ch: FileChannel, _ body: @escaping () -> Void) {
        DispatchQueue.main.async { [weak self] in if self?.channel === ch { body() } }
    }

    private func note(_ reason: FileReason) {
        message = reason.text
        onChange?()
    }

    // The other side does not want the rest.
    private func stopped(_ body: Data) {
        guard body.count >= 5, let j = job, Data(Msg.u32(j.id)) == body.prefix(4) else { return }
        j.stop()
        note(FileReason(rawValue: body[4]) ?? .badData)
    }

    func send(_ urls: [URL], done: @escaping (Outcome) -> Void) {
        guard let ch = channel else { done(.lost); return }
        job?.stop()
        let j = Job(nextId)
        nextId &+= 1
        job = j
        sendPercent = 0
        message = nil
        onChange?()
        work.async { [weak self] in
            var outcome = Outcome.sent, reason: FileReason?
            do {
                let (items, total) = try FileSender.collect(urls, cancelled: { j.isStopped })
                var shown = Date.distantPast
                try FileSender.run(id: j.id, items: items, total: total, emit: { try ch.send($0, $1) },
                                   cancelled: { j.isStopped }, progress: { sent in
                    guard Date().timeIntervalSince(shown) > 0.2 else { return }
                    shown = Date()
                    let p = Int(sent * 100 / max(total, 1))
                    self?.main(ch) { if self?.job === j { self?.sendPercent = p; self?.onChange?() } }
                })
            } catch let p as FileProblem {
                outcome = .dropped
                reason = p.reason
                ch.post(Msg.fileAbort, Data(Msg.u32(j.id)) + Data([p.reason.rawValue]))
            } catch { outcome = .lost }
            DispatchQueue.main.async {
                if let self = self, self.job === j {
                    self.job = nil
                    if let r = reason, r != .cancelled || self.message == nil { self.message = r.text }
                    if outcome == .sent { self.message = "파일 \(urls.count)개를 보냈습니다" }
                    self.onChange?()
                }
                done(outcome)
            }
        }
    }

    func cancel() {
        job?.stop()
        if let id = incoming, let ch = channel {
            let stop = Data(Msg.u32(id)) + Data([FileReason.cancelled.rawValue])
            ch.post(Msg.fileStop, stop)
            let handler = ch.onMessage
            ch.queue.async { handler?(Msg.fileAbort, stop) }      // drops the partial files
        }
    }
}
