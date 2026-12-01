import AppKit
import Carbon.HIToolbox
import Foundation

// While Windows is being controlled, Caps Lock is remapped to F18 so that macOS neither
// switches its own input source nor hides how long the key is held.
final class CapsRemap {
    private static let caps: UInt64 = 0x7_0000_0039
    private static let f18: UInt64 = 0x7_0000_006D
    private let queue = DispatchQueue(label: "keybridge.hidutil")
    private let marker = Config.directory.appendingPathComponent("caps-remapped")

    private func hidutil(_ args: [String]) -> Data? {
        let p = Process()
        let out = Pipe()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/hidutil")
        p.arguments = args
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        do { try p.run() } catch { return nil }
        let data = out.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return p.terminationStatus == 0 ? data : nil
    }

    // nil means the current mapping could not be understood, so it must not be overwritten.
    private func current() -> [[String: UInt64]]? {
        guard let data = hidutil(["property", "--get", "UserKeyMapping"]),
              let text = String(data: data, encoding: .utf8) else { return nil }
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if t.isEmpty || t == "(null)" { return [] }
        guard let list = try? PropertyListSerialization.propertyList(from: Data(t.utf8), options: [], format: nil),
              let rows = list as? [[String: Any]] else { return nil }
        var result: [[String: UInt64]] = []
        for row in rows {
            var one: [String: UInt64] = [:]
            for (k, v) in row {
                guard let n = UInt64("\(v)") else { return nil }
                one[k] = n
            }
            result.append(one)
        }
        return result
    }

    private func write(_ rows: [[String: UInt64]]) {
        guard let json = try? JSONSerialization.data(withJSONObject: ["UserKeyMapping": rows]),
              let text = String(data: json, encoding: .utf8) else { return }
        _ = hidutil(["property", "--set", text])
    }

    func enable() {
        queue.async { [self] in
            guard let rows = current(), !rows.contains(where: { $0["HIDKeyboardModifierMappingSrc"] == CapsRemap.caps }) else { return }
            try? Data().write(to: marker)
            write(rows + [["HIDKeyboardModifierMappingSrc": CapsRemap.caps, "HIDKeyboardModifierMappingDst": CapsRemap.f18]])
        }
    }

    private func undo() {
        guard FileManager.default.fileExists(atPath: marker.path), let rows = current() else { return }
        write(rows.filter { !($0["HIDKeyboardModifierMappingSrc"] == CapsRemap.caps && $0["HIDKeyboardModifierMappingDst"] == CapsRemap.f18) })
        try? FileManager.default.removeItem(at: marker)
    }

    func disable() { queue.async { [self] in undo() } }
    func disableNow() { queue.sync { undo() } }
}

// Hiding the cursor from a background app needs a private WindowServer property. Best effort.
enum CursorHider {
    private typealias Connection = @convention(c) () -> Int32
    private typealias SetProperty = @convention(c) (Int32, Int32, CFString, CFTypeRef) -> Int32
    private static var hidden = false

    static func prepare() {
        guard let lib = dlopen(nil, RTLD_LAZY),
              let a = dlsym(lib, "_CGSDefaultConnection"),
              let b = dlsym(lib, "CGSSetConnectionProperty") else { return }
        let id = unsafeBitCast(a, to: Connection.self)()
        _ = unsafeBitCast(b, to: SetProperty.self)(id, id, "SetsCursorInBackground" as CFString, kCFBooleanTrue)
    }

    static func set(_ hide: Bool) {
        if hide == hidden { return }
        hidden = hide
        if hide { CGDisplayHideCursor(CGMainDisplayID()) } else { CGDisplayShowCursor(CGMainDisplayID()) }
    }
}

// Captures input and decides which computer gets it. Main thread only.
final class InputController {
    private let server: Server
    private let caps: CapsRemap
    private let config: Config
    private var tap: CFMachPort?
    private(set) var remote = false
    private var epoch: UInt32 = 0
    private var park = CGPoint.zero
    private var edgeDisplay = CGRect.zero
    // Keys belong to the side they were pressed on; their release goes there too.
    private var localKeys = Set<Int64>(), remoteKeys = Set<Int64>(), swallowed = Set<Int64>()
    private var localButtons = Set<Int>(), remoteButtons = Set<Int>()
    private var scrollX = 0.0, scrollY = 0.0
    private var moveX = 0.0, moveY = 0.0

    var onChange: (() -> Void)?

    init(server: Server, caps: CapsRemap, config: Config) {
        self.server = server
        self.caps = caps
        self.config = config
    }

    var running: Bool { tap != nil }

    func start() -> Bool {
        if tap != nil { return true }
        let types: [CGEventType] = [.mouseMoved, .leftMouseDown, .leftMouseUp, .leftMouseDragged,
                                    .rightMouseDown, .rightMouseUp, .rightMouseDragged,
                                    .otherMouseDown, .otherMouseUp, .otherMouseDragged,
                                    .scrollWheel, .keyDown, .keyUp, .flagsChanged]
        let mask = types.reduce(CGEventMask(0)) { $0 | (CGEventMask(1) << CGEventMask($1.rawValue)) }
        let callback: CGEventTapCallBack = { _, type, event, info in
            guard let info = info else { return Unmanaged.passUnretained(event) }
            let me = Unmanaged<InputController>.fromOpaque(info).takeUnretainedValue()
            return me.handle(type, event) ? nil : Unmanaged.passUnretained(event)
        }
        guard let port = CGEvent.tapCreate(tap: .cghidEventTap, place: .headInsertEventTap, options: .defaultTap,
                                           eventsOfInterest: mask, callback: callback,
                                           userInfo: Unmanaged.passUnretained(self).toOpaque()) else { return false }
        tap = port
        let source = CFMachPortCreateRunLoopSource(kCFAllocatorDefault, port, 0)
        CFRunLoopAddSource(CFRunLoopGetMain(), source, .commonModes)
        CGEvent.tapEnable(tap: port, enable: true)
        CursorHider.prepare()
        return true
    }

    // MARK: switching

    private func displays() -> [CGRect] {
        var ids = [CGDirectDisplayID](repeating: 0, count: 16)
        var count: UInt32 = 0
        guard CGGetActiveDisplayList(16, &ids, &count) == .success else { return [] }
        return ids.prefix(Int(count)).map { CGDisplayBounds($0) }
    }

    func enter(from point: CGPoint) {
        guard !remote, let peer = server.peer, peer.ready, localButtons.isEmpty else { return }
        let all = displays()
        guard let screen = all.first(where: { $0.contains(point) }) ?? all.first else { return }
        edgeDisplay = screen
        let f = config.edge <= 1 ? (point.y - screen.minY) / screen.height : (point.x - screen.minX) / screen.width
        remote = true
        epoch &+= 1
        scrollX = 0; scrollY = 0; moveX = 0; moveY = 0
        park = CGPoint(x: screen.midX, y: screen.midY)
        server.send(Msg.enter, Msg.u32(epoch) + [UInt8(config.edge)] + Msg.u16(Int(max(0, min(1, f)) * 65535)))
        caps.enable()
        CursorHider.set(true)
        CGWarpMouseCursorPosition(park)
        CGAssociateMouseAndMouseCursorPosition(0)
        onChange?()
    }

    // Safe to call at any time.
    func leave(frac: Double = 0.5) {
        guard remote else { return }
        remote = false
        server.send(Msg.leave)
        caps.disable()
        var p = CGPoint(x: edgeDisplay.minX + frac * (edgeDisplay.width - 1), y: edgeDisplay.minY + frac * (edgeDisplay.height - 1))
        switch config.edge {
        case 0: p.x = edgeDisplay.minX + 4
        case 1: p.x = edgeDisplay.maxX - 5
        case 2: p.y = edgeDisplay.minY + 4
        default: p.y = edgeDisplay.maxY - 5
        }
        CGWarpMouseCursorPosition(p)
        CGAssociateMouseAndMouseCursorPosition(1)
        CursorHider.set(false)
        onChange?()
    }

    func returned(_ body: Data) {
        let b = [UInt8](body)
        guard b.count >= 6, remote else { return }
        let e = UInt32(b[0]) << 24 | UInt32(b[1]) << 16 | UInt32(b[2]) << 8 | UInt32(b[3])
        guard e == epoch else { return }      // answer to an earlier visit
        leave(frac: Double(Int(b[4]) << 8 | Int(b[5])) / 65535)
    }

    private func atEdge(_ event: CGEvent) -> Bool {
        let p = event.location
        let dx = event.getDoubleValueField(.mouseEventDeltaX), dy = event.getDoubleValueField(.mouseEventDeltaY)
        let all = displays()
        guard let s = all.first(where: { $0.contains(p) }) else { return false }
        let beyond: CGPoint
        switch config.edge {
        case 0: guard p.x <= s.minX + 1, dx < 0 else { return false }; beyond = CGPoint(x: s.minX - 2, y: p.y)
        case 1: guard p.x >= s.maxX - 1.5, dx > 0 else { return false }; beyond = CGPoint(x: s.maxX + 1, y: p.y)
        case 2: guard p.y <= s.minY + 1, dy < 0 else { return false }; beyond = CGPoint(x: p.x, y: s.minY - 2)
        default: guard p.y >= s.maxY - 1.5, dy > 0 else { return false }; beyond = CGPoint(x: p.x, y: s.maxY + 1)
        }
        return !all.contains { $0.contains(beyond) }
    }

    // MARK: events. Returns true when the Mac must not see the event.

    private func handle(_ type: CGEventType, _ event: CGEvent) -> Bool {
        switch type {
        case .tapDisabledByTimeout, .tapDisabledByUserInput:
            if let tap = tap { CGEvent.tapEnable(tap: tap, enable: true) }
            return false
        case .keyDown, .keyUp: return key(event, down: type == .keyDown)
        case .flagsChanged: return modifier(event)
        case .mouseMoved, .leftMouseDragged, .rightMouseDragged, .otherMouseDragged: return moved(type, event)
        case .leftMouseDown: return mouseButton(0, true)
        case .leftMouseUp: return mouseButton(0, false)
        case .rightMouseDown: return mouseButton(1, true)
        case .rightMouseUp: return mouseButton(1, false)
        case .otherMouseDown, .otherMouseUp:
            return mouseButton(Int(event.getIntegerValueField(.mouseEventButtonNumber)), type == .otherMouseDown)
        case .scrollWheel: return scroll(event)
        default: return false
        }
    }

    private func hotkey(_ code: Int64, _ event: CGEvent) -> Bool {
        guard event.flags.isSuperset(of: [.maskControl, .maskAlternate, .maskCommand]) else { return false }
        if remote, code == 53 || code == 123 { leave(); return true }                  // Esc or left arrow
        if !remote, code == 124, server.peer != nil { enter(from: event.location); return true }  // right arrow
        return false
    }

    private func sendKey(_ code: Int64, _ down: Bool, _ again: Bool = false) {
        server.send(Msg.key, Msg.u16(Int(code)) + [down ? 1 : 0, again ? 1 : 0])
    }

    private func key(_ event: CGEvent, down: Bool) -> Bool {
        let code = event.getIntegerValueField(.keyboardEventKeycode)
        let again = event.getIntegerValueField(.keyboardEventAutorepeat) != 0
        if swallowed.contains(code) {             // the hotkey itself goes to neither side
            if !down { swallowed.remove(code) }
            if !down || again { return true }
        }
        if down && !again && hotkey(code, event) { swallowed.insert(code); return true }
        return route(code, down, again)
    }

    private func route(_ code: Int64, _ down: Bool, _ again: Bool) -> Bool {
        if down {
            if remote {
                if localKeys.contains(code) { return false }
                remoteKeys.insert(code)
                sendKey(code, true, again)
                return true
            }
            if remoteKeys.contains(code) {
                if again { return true }          // still held from Windows
                remoteKeys.remove(code)
            }
            localKeys.insert(code)
            return false
        }
        if localKeys.remove(code) != nil { return false }
        if remoteKeys.remove(code) != nil {
            if remote { sendKey(code, false) }
            return true
        }
        return remote
    }

    private func modifier(_ event: CGEvent) -> Bool {
        let code = event.getIntegerValueField(.keyboardEventKeycode)
        let bits: [Int64: UInt64] = [59: 0x1, 56: 0x2, 60: 0x4, 55: 0x8, 54: 0x10, 58: 0x20, 61: 0x40, 62: 0x2000]
        if code == 57 {                           // only if the F18 remap is not in place
            if remote { sendKey(57, true); sendKey(57, false) }
            return remote
        }
        guard let bit = bits[code] else { return remote }
        return route(code, event.flags.rawValue & bit != 0, false)
    }

    private func mouseButton(_ n: Int, _ down: Bool) -> Bool {
        if down {
            if remote {
                remoteButtons.insert(n)
                server.send(Msg.button, [UInt8(clamping: n), 1])
                return true
            }
            localButtons.insert(n)
            return false
        }
        if localButtons.remove(n) != nil { return false }
        if remoteButtons.remove(n) != nil {
            if remote { server.send(Msg.button, [UInt8(clamping: n), 0]) }
            return true
        }
        return remote
    }

    private func moved(_ type: CGEventType, _ event: CGEvent) -> Bool {
        if !remote {
            if type == .mouseMoved, localButtons.isEmpty, server.peer != nil, atEdge(event) {
                enter(from: event.location)
                return remote
            }
            return false
        }
        moveX += event.getDoubleValueField(.mouseEventDeltaX)
        moveY += event.getDoubleValueField(.mouseEventDeltaY)
        let dx = Int(moveX), dy = Int(moveY)
        moveX -= Double(dx); moveY -= Double(dy)
        if dx != 0 || dy != 0 { server.send(Msg.move, Msg.i16(dx) + Msg.i16(dy)) }
        let p = event.location
        if abs(p.x - park.x) > 100 || abs(p.y - park.y) > 100 {
            CGWarpMouseCursorPosition(park)
            CGAssociateMouseAndMouseCursorPosition(0)
        }
        return true
    }

    private func scroll(_ event: CGEvent) -> Bool {
        guard remote else { return false }
        if event.getIntegerValueField(.scrollWheelEventIsContinuous) != 0 {
            scrollY += event.getDoubleValueField(.scrollWheelEventPointDeltaAxis1) * 2
            scrollX -= event.getDoubleValueField(.scrollWheelEventPointDeltaAxis2) * 2
        } else {
            scrollY += Double(event.getIntegerValueField(.scrollWheelEventDeltaAxis1)) * 120
            scrollX -= Double(event.getIntegerValueField(.scrollWheelEventDeltaAxis2)) * 120
        }
        let x = Int(scrollX), y = Int(scrollY)
        scrollX -= Double(x); scrollY -= Double(y)
        if x != 0 || y != 0 { server.send(Msg.wheel, Msg.i16(x) + Msg.i16(y)) }
        return true
    }
}
