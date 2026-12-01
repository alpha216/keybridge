import AppKit
import CryptoKit
import Foundation

// The first connection of a PC. Neither side knows the other yet, so both show a number made from everything
// that was exchanged. The PC commits to its values before it sees the Mac's, so nobody in between can try
// values until the two numbers agree. Must match Pairing in windows/src/Crypto.cs.
enum Pairing {
    static let commitLength = 4 + 32, revealLength = 65 + 16
    static let psk = Data(SHA256.hash(data: Data("keybridge-pair-v1".utf8)))

    static func commit(_ reveal: Data) -> Data {
        Data(SHA256.hash(data: Data("keybridge-commit-v1".utf8) + reveal))
    }

    static func number(zHash: Data, clientHello: Data, serverHello: Data) -> String {
        let h = SHA256.hash(data: Data("keybridge-sas-v1".utf8) + zHash + clientHello + serverHello)
        let n = h.prefix(4).reduce(UInt32(0)) { $0 << 8 | UInt32($1) } % 1_000_000
        return String(format: "%06u", n)
    }

    static func pretty(_ number: String) -> String { number.prefix(3) + " " + number.suffix(3) }

    // Names come from the other side and are shown to the user.
    static func clean(_ name: String) -> String {
        let s = String(name.unicodeScalars.filter {
            $0.properties.generalCategory != .control && $0.properties.generalCategory != .format
                && $0.properties.generalCategory != .lineSeparator && $0.properties.generalCategory != .paragraphSeparator
        }.map { Character($0) }.prefix(40)).trimmingCharacters(in: .whitespaces)
        return s.isEmpty ? "이름 없는 PC" : s
    }

    enum Refusal: UInt8 { case denied = 1, timedOut = 2, busy = 3 }
}

struct PairedDevice: Codable, Equatable {
    var name: String
    var key: Data
    var added: Date
}

// PCs the user allowed, each with its own key.
final class DeviceStore {
    private let file: URL
    private(set) var devices: [String: PairedDevice] = [:]
    private(set) var unsavedRemovals: [String: PairedDevice] = [:]

    init(_ file: URL) {
        self.file = file
        if let d = try? Data(contentsOf: file), let v = try? JSONDecoder().decode([String: PairedDevice].self, from: d) {
            devices = v.filter { $0.value.key.count == 32 }
        }
    }

    static func hex(_ id: Data) -> String { id.map { String(format: "%02x", $0) }.joined() }

    func key(_ id: Data) -> Data? { devices[DeviceStore.hex(id)]?.key }

    // false when it could not be stored; then nothing changed.
    func add(_ id: Data, name: String, key: Data) -> Bool {
        let hex = DeviceStore.hex(id)
        guard unsavedRemovals[hex] == nil else { return false }
        let before = devices
        devices[hex] = PairedDevice(name: name, key: key, added: Date())
        if save() { return true }
        devices = before
        return false
    }

    func remove(_ hex: String) -> Bool {
        if let removed = devices.removeValue(forKey: hex) { unsavedRemovals[hex] = removed }
        return unsavedRemovals[hex] == nil || save()
    }

    private func save() -> Bool {
        guard let d = try? JSONEncoder().encode(devices) else { return false }
        // Created private rather than made private afterwards: it holds keys.
        let temp = file.appendingPathExtension("new")
        try? FileManager.default.removeItem(at: temp)
        let fd = open(temp.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { return false }
        defer { try? FileManager.default.removeItem(at: temp) }
        let written = d.withUnsafeBytes { write(fd, $0.baseAddress, $0.count) }
        guard Darwin.close(fd) == 0, written == d.count else { return false }
        guard rename(temp.path, file.path) == 0 else { return false }
        unsavedRemovals.removeAll()
        return true
    }
}

// A PC that waits for the user's answer.
struct PairRequest {
    let token: UUID                              // one per attempt
    let id: Data
    let name: String, address: String, number: String
    let answer: (Pairing.Refusal?) -> Void       // nil allows it
}

// Keeps a PC from asking again and again.
struct PairGate {
    static let pause: TimeInterval = 300
    private var refused: [String: Date] = [:]

    mutating func refuse(_ address: String, at now: Date) {
        refused = refused.filter { now.timeIntervalSince($0.value) < PairGate.pause }
        refused[address] = now
    }

    func blocks(_ address: String, at now: Date) -> Bool {
        refused[address].map { now.timeIntervalSince($0) < PairGate.pause } ?? false
    }
}

// Not a modal alert: that would hold up the connections. Never takes the keyboard, so that typing cannot allow anything.
final class PairPanel: NSObject {
    static let timeout: TimeInterval = 60
    private var panel: NSPanel?
    private var request: PairRequest?
    private var timer: Timer?

    var isOpen: Bool { panel != nil }

    func show(_ r: PairRequest) {
        request = r
        let p = NSPanel(contentRect: NSRect(x: 0, y: 0, width: 380, height: 190), styleMask: [.titled, .nonactivatingPanel], backing: .buffered, defer: false)
        p.title = "KeyBridge 연결 요청"
        p.level = .floating
        p.isReleasedWhenClosed = false
        p.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        let text = NSTextField(wrappingLabelWithString: "\u{201C}\(r.name)\u{201D} (\(r.address))에서 이 맥의 키보드와 마우스로 조작할 수 있게 연결하려고 합니다. Windows에 같은 번호가 보이면 허용하세요.")
        text.frame = NSRect(x: 20, y: 108, width: 340, height: 64)
        let number = NSTextField(labelWithString: Pairing.pretty(r.number))
        number.font = .monospacedDigitSystemFont(ofSize: 30, weight: .semibold)
        number.alignment = .center
        number.frame = NSRect(x: 20, y: 60, width: 340, height: 40)
        let deny = NSButton(title: "거부", target: self, action: #selector(denied)), allow = NSButton(title: "허용", target: self, action: #selector(allowed))
        deny.frame = NSRect(x: 190, y: 14, width: 80, height: 32)
        allow.frame = NSRect(x: 280, y: 14, width: 80, height: 32)
        for v in [text, number, deny, allow] { p.contentView!.addSubview(v) }
        p.center()
        p.orderFrontRegardless()
        panel = p
        let t = Timer(timeInterval: PairPanel.timeout, repeats: false) { [weak self] _ in self?.finish(.timedOut) }
        RunLoop.main.add(t, forMode: .common)
        timer = t
    }

    // The PC went away.
    func withdraw(_ token: UUID) {
        guard request?.token == token else { return }
        request = nil
        close()
    }

    @objc private func allowed() { finish(nil) }
    @objc private func denied() { finish(.denied) }

    private func finish(_ refusal: Pairing.Refusal?) {
        let r = request
        request = nil
        close()
        r?.answer(refusal)
    }

    private func close() {
        timer?.invalidate()
        timer = nil
        panel?.close()
        panel = nil
    }
}

enum PairingTests {
    static func run() -> Bool {
        var ok = true
        func check(_ name: String, _ pass: Bool) { if !pass { ok = false; print("pairing test failed: \(name)") } }
        let z = Data(SHA256.hash(data: Data(count: 32)))
        // The same values are checked in windows/tests/Tests.cs.
        check("number", Pairing.number(zHash: z, clientHello: Data("hello-c".utf8), serverHello: Data("hello-s".utf8)) == "147731")
        check("commit", DeviceStore.hex(Pairing.commit(Data("reveal".utf8))) == "dbc87a334b18ef363ae042c76933642a119cfe07c24b23a44d452cd8a88c3db4")
        check("pretty", Pairing.pretty("012345") == "012 345")
        check("name", Pairing.clean(" PC\n\u{202E}한글\u{7} ") == "PC한글")
        check("empty name", Pairing.clean("\n") == "이름 없는 PC")
        check("long name", Pairing.clean(String(repeating: "a", count: 99)).count == 40)

        var g = PairGate()
        let t = Date()
        g.refuse("a", at: t)
        check("refused", g.blocks("a", at: t.addingTimeInterval(299)))
        check("later again", !g.blocks("a", at: t.addingTimeInterval(301)))
        check("others may ask", !g.blocks("b", at: t))

        let temp = ProcessInfo.processInfo.environment["TMPDIR"] ?? NSTemporaryDirectory()
        let file = URL(fileURLWithPath: temp).appendingPathComponent("kbdev-" + UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: file) }
        let id = Data((0..<16).map { UInt8($0) }), key = Data(repeating: 7, count: 32)
        let s = DeviceStore(file)
        check("unknown", s.key(id) == nil)
        check("add", s.add(id, name: "PC", key: key))
        check("kept", DeviceStore(file).key(id) == key)
        check("private", (try? FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? Int) == 0o600)
        check("removal saved", s.remove(DeviceStore.hex(id)))
        check("removed", DeviceStore(file).key(id) == nil)
        let fm = FileManager.default
        let folder = file.appendingPathExtension("folder")
        let offline = folder.appendingPathExtension("offline")
        defer { try? fm.removeItem(at: folder); try? fm.removeItem(at: offline) }
        do {
            try fm.createDirectory(at: folder, withIntermediateDirectories: false)
            let stored = folder.appendingPathComponent("devices.json")
            let store = DeviceStore(stored)
            let hex = DeviceStore.hex(id)
            check("device for removal retry", store.add(id, name: "PC", key: key))
            try fm.moveItem(at: folder, to: offline)
            check("failed deletion stays revoked in memory", !store.remove(hex) && store.key(id) == nil)
            check("failed deletion can be retried", store.unsavedRemovals[hex] != nil)
            check("failed deletion rejects reapproval", !store.add(id, name: "PC", key: key))
            try fm.moveItem(at: offline, to: folder)
            check("retry saves deletion", store.remove(hex) && store.unsavedRemovals.isEmpty)
            check("retry persists across restart", DeviceStore(stored).key(id) == nil)
        } catch { check("removal retry setup", false) }
        check("failing to store changes nothing", !DeviceStore(URL(fileURLWithPath: "/nonexistent/x")).add(id, name: "PC", key: key))
        return ok
    }
}
