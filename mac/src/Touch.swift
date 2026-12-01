import CoreFoundation
import Foundation

struct TouchContact: Equatable {
    let id: Int32
    let x: Double, y: Double       // millimetres, origin at the top left, as Windows wants it
}

// Decides what Windows gets to see. One finger keeps moving the pointer the usual way.
// macOS already knows which touches mean pointing, scrolling or a resting thumb; this follows it.
final class TouchFilter {
    private var ids = Set<Int32>()
    private var moved = 0.0
    private var pointing = false, clicking = false, scrolling = false, sending = false
    private var lastKey = -Double.infinity

    var fingers: Int { ids.count }

    // nil: nothing to send. An empty list lifts every finger on Windows.
    func frame(_ contacts: [TouchContact], at now: Double) -> [TouchContact]? {
        let set = Set(contacts.map { $0.id })
        if set != ids {
            ids = set
            moved = 0
            pointing = false
            if set.isEmpty { clicking = false; scrolling = false }
        }
        var out = contacts
        if scrolling, out.count > 2 { out = Array(out.sorted { $0.y < $1.y }.prefix(2)) }   // without the resting thumb
        if out.count < 2 || pointing || clicking || now - lastKey < 0.5 { out = [] }
        if out.isEmpty && !sending { return nil }
        sending = !out.isEmpty
        return out
    }

    // The pointer moved although several fingers are down: macOS takes this for pointing.
    // A few points may still be left over from before the second finger landed.
    func pointerMoved(_ distance: Double) {
        guard ids.count >= 2 else { return }
        moved += distance
        if moved > 8 { pointing = true }
    }

    func scrollBegan() {
        pointing = false
        moved = 0
        if ids.count > 2 { scrolling = true }
    }

    func buttonDown() { if !ids.isEmpty { clicking = true } }

    // Palms rest on the trackpad while typing.
    func keyDown(at now: Double) { lastKey = now }

    func reset() {
        ids = []
        moved = 0
        pointing = false; clicking = false; scrolling = false; sending = false
        lastKey = -Double.infinity
    }
}

// Same layout as windows/src/Touch.cs.
enum TouchMessage {
    static let width = 160.0, height = 115.0        // millimetres of the virtual trackpad on Windows

    static func encode(_ contacts: [TouchContact], at now: Double) -> [UInt8] {
        let used = contacts.prefix(5)
        var b = Msg.u32(UInt32(truncatingIfNeeded: Int64(now * 1000))) + [UInt8(used.count)]
        for c in used {
            b += [UInt8(truncatingIfNeeded: c.id)] + unit(c.x) + unit(c.y)
        }
        return b
    }

    private static func unit(_ mm: Double) -> [UInt8] { Msg.u16(Int(max(0, min(655, mm)) * 100)) }
}

// Reads raw contacts from the trackpads through a private framework, which has no public counterpart.
// Runs only while Windows is being controlled.
final class TouchReader {
    private typealias Device = UnsafeMutableRawPointer
    private typealias Callback = @convention(c) (Device?, UnsafeMutableRawPointer?, Int32, Double, Int32) -> Int32
    private typealias Size = @convention(c) (Device, UnsafeMutablePointer<Int32>, UnsafeMutablePointer<Int32>) -> Int32

    private struct Library {
        let list: @convention(c) () -> Unmanaged<CFArray>?
        let register: @convention(c) (Device, Callback) -> Void
        let unregister: @convention(c) (Device, Callback) -> Void
        let start: @convention(c) (Device, Int32) -> Int32
        let stop: @convention(c) (Device) -> Int32
        let size: Size

        static let shared: Library? = {
            guard let lib = dlopen("/System/Library/PrivateFrameworks/MultitouchSupport.framework/MultitouchSupport", RTLD_NOW),
                  let a = dlsym(lib, "MTDeviceCreateList"), let b = dlsym(lib, "MTRegisterContactFrameCallback"),
                  let c = dlsym(lib, "MTUnregisterContactFrameCallback"), let d = dlsym(lib, "MTDeviceStart"),
                  let e = dlsym(lib, "MTDeviceStop"), let f = dlsym(lib, "MTDeviceGetSensorSurfaceDimensions") else { return nil }
            return Library(list: unsafeBitCast(a, to: (@convention(c) () -> Unmanaged<CFArray>?).self),
                           register: unsafeBitCast(b, to: (@convention(c) (Device, Callback) -> Void).self),
                           unregister: unsafeBitCast(c, to: (@convention(c) (Device, Callback) -> Void).self),
                           start: unsafeBitCast(d, to: (@convention(c) (Device, Int32) -> Int32).self),
                           stop: unsafeBitCast(e, to: (@convention(c) (Device) -> Int32).self),
                           size: unsafeBitCast(f, to: Size.self))
        }()
    }

    // The framework's callback carries no context. Guarded by lock: it runs on the framework's thread.
    private static let lock = NSLock()
    private static var sizes: [UnsafeMutableRawPointer: (w: Double, h: Double)] = [:]
    private static var owner: UnsafeMutableRawPointer?
    private static var deliver: (([TouchContact]) -> Void)?

    private var devices: CFArray?                    // keeps them alive
    private var running: [Device] = []

    static var supported: Bool { Library.shared != nil }
    var active: Bool { !running.isEmpty }

    private static let callback: Callback = { device, raw, count, _, _ in
        guard let device = device else { return 0 }
        lock.lock()
        guard let size = sizes[device], let deliver = deliver, owner == nil || owner == device else { lock.unlock(); return 0 }
        var contacts: [TouchContact] = []
        if let raw = raw {
            for i in 0..<Int(max(0, min(count, 16))) {
                let p = raw + i * 96                 // size of one record
                let state = p.load(fromByteOffset: 20, as: Int32.self)
                guard state == 3 || state == 4 else { continue }       // making contact, touching
                let x = Double(p.load(fromByteOffset: 32, as: Float.self)), y = Double(p.load(fromByteOffset: 36, as: Float.self))
                contacts.append(TouchContact(id: p.load(fromByteOffset: 16, as: Int32.self),
                                             x: (TouchMessage.width - size.w) / 2 + x * size.w,
                                             y: (TouchMessage.height - size.h) / 2 + (1 - y) * size.h))
            }
        }
        owner = contacts.isEmpty ? nil : device      // one trackpad at a time
        lock.unlock()
        deliver(contacts)
        return 0
    }

    // receive runs on the main thread.
    func start(_ receive: @escaping ([TouchContact]) -> Void) {
        stop()
        guard let lib = Library.shared, let list = lib.list()?.takeRetainedValue() else { return }
        devices = list
        var found: [Device: (w: Double, h: Double)] = [:]
        for i in 0..<CFArrayGetCount(list) {
            guard let raw = CFArrayGetValueAtIndex(list, i) else { continue }
            let d = UnsafeMutableRawPointer(mutating: raw)
            var w: Int32 = 0, h: Int32 = 0
            guard lib.size(d, &w, &h) == 0, w >= 9000, h > 0 else { continue }       // a Magic Mouse is narrower
            found[d] = (Double(w) / 100, Double(h) / 100)
        }
        TouchReader.lock.lock()
        TouchReader.sizes = found
        TouchReader.owner = nil
        TouchReader.deliver = { contacts in DispatchQueue.main.async { receive(contacts) } }
        TouchReader.lock.unlock()
        for d in found.keys {
            lib.register(d, TouchReader.callback)
            if lib.start(d, 0) == 0 { running.append(d) } else { lib.unregister(d, TouchReader.callback) }
        }
    }

    func stop() {
        guard let lib = Library.shared else { return }
        TouchReader.lock.lock()
        TouchReader.deliver = nil
        TouchReader.lock.unlock()
        for d in running {
            lib.unregister(d, TouchReader.callback)
            _ = lib.stop(d)
        }
        running = []
        devices = nil
    }
}

enum TouchTests {
    static func run() -> Bool {
        var ok = true
        func check(_ name: String, _ pass: Bool) { if !pass { ok = false; print("touch test failed: \(name)") } }
        func c(_ id: Int32, _ x: Double = 10, _ y: Double = 10) -> TouchContact { TouchContact(id: id, x: x, y: y) }
        let two = [c(1), c(2, 30)], three = [c(1, 10, 5), c(2, 30, 6), c(3, 20, 90)]

        var f = TouchFilter()
        check("one finger stays local", f.frame([c(1)], at: 0) == nil)
        check("two go over", f.frame(two, at: 0.01) == two)
        check("lift when one is left", f.frame([c(1)], at: 0.02) == [])
        check("lifted once", f.frame([c(1)], at: 0.03) == nil)
        check("three go over", f.frame(three, at: 0.04) == three)
        check("all up", f.frame([], at: 0.05) == [])
        check("silent afterwards", f.frame([], at: 0.06) == nil)

        f = TouchFilter()
        _ = f.frame(two, at: 0)
        f.pointerMoved(5)
        check("leftover motion is tolerated", f.frame(two, at: 0.01) == two)
        f.pointerMoved(5)
        check("pointing withdraws the fingers", f.frame(two, at: 0.02) == [])
        check("and keeps them away", f.frame(two, at: 0.03) == nil)
        f.scrollBegan()
        check("scrolling brings them back", f.frame(two, at: 0.04) == two)

        f = TouchFilter()
        _ = f.frame([c(1)], at: 0)
        f.pointerMoved(500)
        check("one finger moving does not count", f.frame(two, at: 0.01) == two)

        f = TouchFilter()
        _ = f.frame(three, at: 0)
        f.scrollBegan()
        check("resting thumb left out of a scroll", f.frame(three, at: 0.01) == Array(three.prefix(2)))

        f = TouchFilter()
        _ = f.frame(two, at: 0)
        f.buttonDown()
        check("click lifts", f.frame(two, at: 0.01) == [])
        check("until every finger is up", f.frame(three, at: 0.02) == nil)
        _ = f.frame([], at: 0.03)
        check("then works again", f.frame(two, at: 0.04) == two)

        f = TouchFilter()
        _ = f.frame(two, at: 0)
        f.pointerMoved(50)
        check("a new finger starts over", f.frame(three, at: 0.01) == three)

        f = TouchFilter()
        f.buttonDown()
        check("a click with a mouse does not eat the next gesture", f.frame(two, at: 0.01) == two)

        f = TouchFilter()
        f.keyDown(at: 1)
        check("palms while typing", f.frame(two, at: 1.3) == nil)
        check("after typing", f.frame(two, at: 1.6) == two)

        // The same bytes are checked in windows/tests/Tests.cs.
        let hex = TouchMessage.encode([c(1, 12.34, 0), c(258, 160, 115)], at: 1.5).map { String(format: "%02x", $0) }.joined()
        check("golden bytes", hex == "000005dc020104d20000023e802cec")
        check("at most five", TouchMessage.encode((0..<9).map { c($0) }, at: 0).count == 30)
        return ok
    }
}
