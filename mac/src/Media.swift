import AppKit

// Volume and playback keys are system events, not key events. Numbers are Msg.media codes;
// must match Mapper.MediaKey in windows/src/KeyMap.cs.
enum MediaKey: UInt8 {
    case volumeUp = 1, volumeDown, mute, play, next, previous

    // NX_KEYTYPE values. Apple keyboards send fast/rewind for next and previous.
    init?(system: Int) {
        switch system {
        case 0: self = .volumeUp
        case 1: self = .volumeDown
        case 7: self = .mute
        case 16: self = .play
        case 17, 19: self = .next
        case 18, 20: self = .previous
        default: return nil             // brightness and the rest stay on the Mac
        }
    }
}

struct MediaEvent: Equatable {
    let key: MediaKey
    let down: Bool, again: Bool

    // data1 of a system-defined event of subtype 8.
    init?(data1: Int) {
        guard let key = MediaKey(system: (data1 >> 16) & 0xFFFF) else { return nil }
        let state = (data1 >> 8) & 0xFF
        guard state == 0x0A || state == 0x0B else { return nil }
        self.key = key
        down = state == 0x0A
        again = data1 & 1 != 0
    }
}

// A key belongs to the side it was pressed on, and so does its release.
struct MediaRouter {
    enum Route { case mac, windows, nobody }
    private var local = Set<MediaKey>(), away = Set<MediaKey>()

    mutating func route(_ e: MediaEvent, remote: Bool) -> Route {
        if e.down {
            if away.contains(e.key), e.again { return remote ? .windows : .nobody }
            if local.contains(e.key), e.again { return .mac }
            away.remove(e.key)
            local.remove(e.key)
            if remote { away.insert(e.key); return .windows }
            local.insert(e.key)
            return .mac
        }
        if away.remove(e.key) != nil { return remote ? .windows : .nobody }
        local.remove(e.key)
        return .mac
    }
}

enum MediaTests {
    static func run() -> Bool {
        var ok = true
        func check(_ name: String, _ pass: Bool) { if !pass { ok = false; print("media test failed: \(name)") } }
        func e(_ key: Int, _ state: Int, _ again: Int = 0) -> MediaEvent? { MediaEvent(data1: key << 16 | state << 8 | again) }
        let down = e(0, 0x0A)!, again = e(0, 0x0A, 1)!, up = e(0, 0x0B)!

        check("volume up", down.key == .volumeUp && down.down && !down.again)
        check("repeat", again.again && again.down)
        check("release", !up.down)
        check("keys", [1, 7, 16, 17, 18, 19, 20].map { MediaKey(system: $0) } == [.volumeDown, .mute, .play, .next, .previous, .next, .previous])
        check("brightness stays", e(2, 0x0A) == nil && e(3, 0x0A) == nil)
        check("unknown state", e(0, 0x0C) == nil)

        var r = MediaRouter()
        check("on the Mac", r.route(down, remote: false) == .mac && r.route(again, remote: false) == .mac && r.route(up, remote: false) == .mac)
        check("on Windows", r.route(down, remote: true) == .windows && r.route(again, remote: true) == .windows && r.route(up, remote: true) == .windows)
        check("release after crossing to Windows", r.route(down, remote: false) == .mac && r.route(again, remote: true) == .mac && r.route(up, remote: true) == .mac)
        check("release after coming back", r.route(down, remote: true) == .windows && r.route(again, remote: false) == .nobody && r.route(up, remote: false) == .nobody)
        check("clean afterwards", r.route(down, remote: false) == .mac)
        return ok
    }
}
