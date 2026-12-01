import Darwin
import Foundation

// Must stay compatible with windows/src/Files.cs.
enum FileReason: UInt8 {
    case tooBig = 1, unreadable = 2, cancelled = 3, badData = 4, tooMany = 5, storageLimit = 6

    var text: String {
        switch self {
        case .tooBig: return "파일이 2GB를 넘어 보내지 않았습니다"
        case .unreadable: return "파일을 읽지 못해 보내지 않았습니다"
        case .cancelled: return "파일 전송을 취소했습니다"
        case .badData: return "파일을 저장하지 못했습니다"
        case .storageLimit: return "파일 수신 저장 공간 한도에 도달했습니다"
        case .tooMany: return "파일이 너무 많거나 경로가 길어 보내지 않았습니다"
        }
    }
}

struct FileProblem: Error {
    let reason: FileReason
    init(_ reason: FileReason) { self.reason = reason }
}

enum FileLimit {
    static let total: UInt64 = 2 << 30
    static let received: UInt64 = 8 << 30
    static let freeSpace: UInt64 = 1 << 30
    static let receivedTransfers = 128
    static let entries = 20_000
    static let path = 1024
    static let chunk = 256 * 1024
    static let keep: TimeInterval = 7 * 86_400
}

struct FileItem {
    let path: String      // on this Mac
    let rel: String       // sent to the other side, "/" between components
    let dir: Bool
    let size: UInt64
}

enum FileSender {
    // Links are left out: following them could send something the user never selected.
    static func collect(_ urls: [URL], cancelled: () -> Bool = { false }) throws -> (items: [FileItem], total: UInt64) {
        var items: [FileItem] = [], total: UInt64 = 0
        var names = Set<String>()

        func add(_ path: String, _ rel: String) throws {
            if cancelled() { throw FileProblem(.cancelled) }
            var st = stat()
            guard lstat(path, &st) == 0 else { throw FileProblem(.unreadable) }
            let kind = st.st_mode & S_IFMT
            guard kind == S_IFDIR || kind == S_IFREG else { return }
            guard items.count < FileLimit.entries, rel.utf8.count <= FileLimit.path else { throw FileProblem(.tooMany) }
            if kind == S_IFREG {
                total += UInt64(st.st_size)
                guard total <= FileLimit.total else { throw FileProblem(.tooBig) }
                items.append(FileItem(path: path, rel: rel, dir: false, size: UInt64(st.st_size)))
                return
            }
            items.append(FileItem(path: path, rel: rel, dir: true, size: 0))
            guard let children = try? FileManager.default.contentsOfDirectory(atPath: path) else { throw FileProblem(.unreadable) }
            for child in children.sorted() where child != ".DS_Store" {
                try add(path + "/" + child, rel + "/" + child.precomposedStringWithCanonicalMapping)
            }
        }

        for url in urls {
            let path = ((url as NSURL).filePathURL ?? url).path
            let name = (path as NSString).lastPathComponent.precomposedStringWithCanonicalMapping
            guard !name.isEmpty, name != "/" else { throw FileProblem(.unreadable) }
            // Two selected items from different folders may share a name.
            var unique = name, n = 2
            while !names.insert(unique.lowercased()).inserted { unique = FileName.numbered(name, n); n += 1 }
            try add(path, unique)
        }
        guard !items.isEmpty else { throw FileProblem(.unreadable) }
        return (items, total)
    }

    static func run(id: UInt32, items: [FileItem], total: UInt64, emit: (UInt8, Data) throws -> Void,
                    cancelled: () -> Bool = { false }, progress: (UInt64) -> Void = { _ in }) throws {
        let head = Data(Msg.u32(id))
        try emit(Msg.fileOffer, head + Data(Msg.u64(total) + Msg.u32(UInt32(items.count))))
        var sent: UInt64 = 0
        for item in items {
            if cancelled() { throw FileProblem(.cancelled) }
            try emit(Msg.fileEntry, head + Data([item.dir ? 1 : 0] + Msg.u64(item.size)) + Data(item.rel.utf8))
            if item.dir { continue }
            let fd = open(item.path, O_RDONLY | O_NOFOLLOW)
            guard fd >= 0 else { throw FileProblem(.unreadable) }
            defer { Darwin.close(fd) }
            var left = item.size
            var buffer = [UInt8](repeating: 0, count: FileLimit.chunk)
            while left > 0 {
                if cancelled() { throw FileProblem(.cancelled) }
                let n = read(fd, &buffer, Int(min(UInt64(buffer.count), left)))
                guard n > 0 else { throw FileProblem(.unreadable) }      // it shrank or failed
                try emit(Msg.fileData, head + Data(buffer[0..<n]))
                left -= UInt64(n)
                sent += UInt64(n)
                progress(sent)
            }
        }
        try emit(Msg.fileEnd, head)
    }
}

enum FileName {
    // nil when the path could leave the folder it is meant for.
    static func parts(_ rel: String) -> [String]? {
        guard !rel.isEmpty, rel.utf8.count <= FileLimit.path, !rel.utf8.contains(0) else { return nil }
        let parts = rel.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        return parts.contains { $0.isEmpty || $0 == "." || $0 == ".." } ? nil : parts
    }

    static func numbered(_ name: String, _ n: Int) -> String {
        let ext = (name as NSString).pathExtension, base = (name as NSString).deletingPathExtension
        return ext.isEmpty ? "\(name) (\(n))" : "\(base) (\(n)).\(ext)"
    }
}

// Writes one incoming transfer at a time into a fresh folder. Trusts nothing about the sender.
final class FileReceiver {
    enum Event: Equatable { case none, started, finished([URL]), aborted(FileReason) }

    private let root: URL
    private let storageLimit: UInt64
    private var folder: URL?
    private var reservation: Int32 = -1
    private var count = 0, seen = 0
    private var fd: Int32 = -1
    private var left: UInt64 = 0, declared: UInt64 = 0
    private var tops: [URL] = []
    private(set) var id: UInt32?
    private(set) var total: UInt64 = 0
    private(set) var got: UInt64 = 0

    init(root: URL, storageLimit: UInt64 = FileLimit.received) {
        self.root = root
        self.storageLimit = storageLimit
    }
    deinit { reset() }

    // Drops an unfinished transfer and what it wrote.
    func reset() {
        if fd >= 0 { Darwin.close(fd); fd = -1 }
        if let f = folder { try? FileManager.default.removeItem(at: f) }
        clear()
    }

    private func clear() {
        if reservation >= 0 { Darwin.close(reservation); reservation = -1 }
        folder = nil; id = nil; tops = []
        count = 0; seen = 0; left = 0; declared = 0; total = 0; got = 0
    }

    func handle(_ type: UInt8, _ body: Data) throws -> Event {
        let b = Data(body)
        guard b.count >= 4 else { throw FileProblem(.badData) }
        let from = UInt32(truncatingIfNeeded: FileReceiver.number(b, 0, 4))
        if type == Msg.fileOffer { try offer(from, b); return .started }
        if type == Msg.fileAbort {
            let reason = b.count > 4 ? FileReason(rawValue: b[4]) ?? .badData : .badData
            if from == id { reset() }
            return .aborted(reason)
        }
        guard from == id else { return .none }        // left over from a transfer that was stopped
        switch type {
        case Msg.fileEntry: try entry(b)
        case Msg.fileData: try data(b)
        case Msg.fileEnd:
            guard fd < 0, seen == count, got == total else { throw FileProblem(.badData) }
            let result = tops
            clear()                                   // keeps the files
            return .finished(result)
        default: break
        }
        return .none
    }

    private func offer(_ from: UInt32, _ b: Data) throws {
        reset()
        guard b.count == 16 else { throw FileProblem(.badData) }
        let size = FileReceiver.number(b, 4, 8), entries = FileReceiver.number(b, 12, 4)
        guard size <= FileLimit.total else { throw FileProblem(.tooBig) }
        guard entries >= 1, entries <= UInt64(FileLimit.entries) else { throw FileProblem(.tooMany) }
        let f = root.appendingPathComponent(UUID().uuidString)
        do {
            let fm = FileManager.default
            try fm.createDirectory(at: root, withIntermediateDirectories: true,
                                   attributes: [.posixPermissions: 0o700])
            reservation = try Self.lock(root)
            let folders = try Self.receivedFolders(root)
            try checkSpace(size, folders: folders)
            try fm.createDirectory(at: f, withIntermediateDirectories: false,
                                   attributes: [.posixPermissions: 0o700])
        } catch {
            clear()
            throw (error as? FileProblem) ?? FileProblem(.badData)
        }
        folder = f; id = from; total = size; count = Int(entries)
    }

    private func entry(_ b: Data) throws {
        guard let folder = folder, fd < 0, seen < count, b.count > 13,
              let rel = String(data: b.subdata(in: 13..<b.count), encoding: .utf8),
              let parts = FileName.parts(rel) else { throw FileProblem(.badData) }
        let size = FileReceiver.number(b, 5, 8)
        guard b[4] <= 1, b[4] == 0 || size == 0, size <= total - declared else { throw FileProblem(.badData) }
        seen += 1
        declared += size
        let parent = parts.dropLast().reduce(folder) { $0.appendingPathComponent($1) }
        var target = parent.appendingPathComponent(parts.last!)
        do {
            try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
            if b[4] == 1 { try FileManager.default.createDirectory(at: target, withIntermediateDirectories: true) }
        } catch { throw FileProblem(.badData) }
        if b[4] == 0 {
            var n = 2
            while true {
                fd = open(target.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
                if fd >= 0 { break }
                guard errno == EEXIST, n < 100 else { throw FileProblem(.badData) }
                target = parent.appendingPathComponent(FileName.numbered(parts.last!, n))
                n += 1
            }
            left = size
            if left == 0 { try finishFile() }
        }
        let top = parts.count == 1 ? target : folder.appendingPathComponent(parts[0])
        if !tops.contains(where: { $0.path == top.path }) { tops.append(top) }
    }

    private func data(_ b: Data) throws {
        let n = b.count - 4
        guard fd >= 0, n > 0, UInt64(n) <= left else { throw FileProblem(.badData) }
        try b.withUnsafeBytes { raw in
            var at = 4
            while at < raw.count {
                let w = write(fd, raw.baseAddress! + at, raw.count - at)
                guard w > 0 else { throw FileProblem(.badData) }     // disk full, for example
                at += w
            }
        }
        left -= UInt64(n)
        got += UInt64(n)
        if left == 0 { try finishFile() }
    }

    private func finishFile() throws {
        let r = Darwin.close(fd)
        fd = -1
        guard r == 0 else { throw FileProblem(.badData) }
    }

    private static func number(_ b: Data, _ at: Int, _ n: Int) -> UInt64 {
        b[at..<at + n].reduce(0) { $0 << 8 | UInt64($1) }
    }

    // Only touches folders this class made.
    static func clean(_ root: URL) {
        guard let reservation = try? lock(root) else { return }
        defer { Darwin.close(reservation) }
        _ = try? receivedFolders(root)
    }

    // Hold the lock until completion or cancellation so reconnecting receivers and other
    // app processes cannot spend the same disk space or remove an active transfer.
    private static func lock(_ root: URL) throws -> Int32 {
        let path = root.appendingPathComponent(".receive.lock").path
        let fd = open(path, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw FileProblem(.badData) }
        guard flock(fd, LOCK_EX | LOCK_NB) == 0 else {
            Darwin.close(fd)
            throw FileProblem(.storageLimit)
        }
        return fd
    }

    private static func receivedFolders(_ root: URL) throws -> [URL] {
        let fm = FileManager.default
        let keys: Set<URLResourceKey> = [.isDirectoryKey, .isSymbolicLinkKey, .contentModificationDateKey]
        let urls = try fm.contentsOfDirectory(at: root, includingPropertiesForKeys: Array(keys))
        let expiry = Date(timeIntervalSinceNow: -FileLimit.keep)
        var kept: [URL] = []
        for url in urls where UUID(uuidString: url.lastPathComponent) != nil {
            let values = try url.resourceValues(forKeys: keys)
            guard values.isDirectory == true, values.isSymbolicLink != true else { continue }
            if let modified = values.contentModificationDate, modified < expiry {
                do { try fm.removeItem(at: url); continue } catch { /* count folders we could not remove */ }
            }
            kept.append(url)
        }
        return kept
    }

    private func checkSpace(_ size: UInt64, folders: [URL]) throws {
        guard size <= storageLimit, folders.count < FileLimit.receivedTransfers else { throw FileProblem(.storageLimit) }
        let volume = try FileManager.default.attributesOfFileSystem(forPath: root.path)
        guard let free = volume[.systemFreeSize] as? NSNumber,
              free.uint64Value >= FileLimit.freeSpace + size else { throw FileProblem(.storageLimit) }
        let keys: Set<URLResourceKey> = [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey]
        var remaining = storageLimit - size
        for folder in folders {
            var failed = false
            let entries = FileManager.default.enumerator(at: folder, includingPropertiesForKeys: Array(keys), errorHandler: { _, _ in
                failed = true
                return false
            })
            guard let entries = entries else { throw FileProblem(.badData) }
            for case let item as URL in entries {
                let values = try item.resourceValues(forKeys: keys)
                if values.isSymbolicLink == true { entries.skipDescendants(); continue }
                guard values.isRegularFile == true else { continue }
                guard let bytes = values.fileSize, bytes >= 0 else { throw FileProblem(.badData) }
                guard UInt64(bytes) <= remaining else { throw FileProblem(.storageLimit) }
                remaining -= UInt64(bytes)
            }
            if failed { throw FileProblem(.badData) }
        }
    }
}

enum FileTests {
    static func run() -> Bool {
        var ok = true
        func check(_ name: String, _ pass: Bool) { if !pass { ok = false; print("file test failed: \(name)") } }
        let fm = FileManager.default
        let temp = ProcessInfo.processInfo.environment["TMPDIR"] ?? NSTemporaryDirectory()
        let base = URL(fileURLWithPath: temp).appendingPathComponent("kbtest-" + UUID().uuidString)
        defer { try? fm.removeItem(at: base) }
        let src = base.appendingPathComponent("src"), root = base.appendingPathComponent("in")
        try? fm.createDirectory(at: src.appendingPathComponent("d/empty"), withIntermediateDirectories: true)

        // The same bytes are checked in windows/tests/Tests.cs.
        let golden = base.appendingPathComponent("g/d")
        try? fm.createDirectory(at: golden, withIntermediateDirectories: true)
        try? Data("hi".utf8).write(to: golden.appendingPathComponent("한.txt".decomposedStringWithCanonicalMapping))
        var hex: [String] = []
        if let (items, total) = try? FileSender.collect([golden]) {
            try? FileSender.run(id: 7, items: items, total: total, emit: { t, b in
                hex.append((Data([t]) + b).map { String(format: "%02x", $0) }.joined())
            })
        }
        check("golden bytes", hex == ["1400000007000000000000000200000002", "150000000701000000000000000064",
                                      "15000000070000000000000000" + "02642fed959c2e747874", "16000000076869", "1700000007"])

        // Round trip with empty, large and nested files; a link must not be followed.
        let big = Data((0..<700_000).map { UInt8(truncatingIfNeeded: $0 &* 31) })
        try? big.write(to: src.appendingPathComponent("d/big.bin"))
        try? Data().write(to: src.appendingPathComponent("zero"))
        try? Data("a".utf8).write(to: src.appendingPathComponent("d/zero"))
        try? fm.createSymbolicLink(atPath: src.appendingPathComponent("d/link").path, withDestinationPath: "/etc/hosts")
        let picks = ["d", "zero", "d/zero"].map { src.appendingPathComponent($0) }
        let r = FileReceiver(root: root)
        var last = FileReceiver.Event.none
        do {
            let (items, total) = try FileSender.collect(picks)
            try FileSender.run(id: 1, items: items, total: total, emit: { last = try r.handle($0, $1) })
        } catch { check("round trip threw \(error)", false) }
        if case .finished(let urls) = last {
            check("top names", urls.map { $0.lastPathComponent } == ["d", "zero", "zero (2)"])
            check("content", (try? Data(contentsOf: urls[0].appendingPathComponent("big.bin"))) == big)
            check("empty file", (try? Data(contentsOf: urls[1])) == Data())
            check("same name", (try? Data(contentsOf: urls[2])) == Data("a".utf8))
            check("empty folder", fm.fileExists(atPath: urls[0].appendingPathComponent("empty").path))
            check("link left out", !fm.fileExists(atPath: urls[0].appendingPathComponent("link").path))
        } else { check("round trip finished", false) }

        func offer(_ total: UInt64, _ count: UInt32) -> Data { Data(Msg.u32(9) + Msg.u64(total) + Msg.u32(count)) }
        func entry(_ path: String, _ size: UInt64, _ dir: UInt8 = 0) -> Data {
            Data(Msg.u32(9) + [dir] + Msg.u64(size)) + Data(path.utf8)
        }
        func refused(_ name: String, _ messages: [(UInt8, Data)]) {
            let x = FileReceiver(root: root)
            var threw = false
            do { for (t, b) in messages { _ = try x.handle(t, b) } } catch { threw = true }
            check("refused: " + name, threw)
        }
        for p in ["../x", "a/../../x", "/etc/x", "a//b", ".", "a/.", "x\0y", "a/"] {
            refused("path \(p)", [(Msg.fileOffer, offer(1, 1)), (Msg.fileEntry, entry(p, 1))])
        }
        refused("total over limit", [(Msg.fileOffer, offer(FileLimit.total + 1, 1))])
        refused("no entries", [(Msg.fileOffer, offer(0, 0))])
        refused("too many entries", [(Msg.fileOffer, offer(0, 20_001))])
        refused("entry over total", [(Msg.fileOffer, offer(1, 1)), (Msg.fileEntry, entry("a", 2))])
        refused("data over entry", [(Msg.fileOffer, offer(1, 1)), (Msg.fileEntry, entry("a", 1)),
                                    (Msg.fileData, Data(Msg.u32(9) + [1, 2]))])
        refused("data without entry", [(Msg.fileOffer, offer(1, 1)), (Msg.fileData, Data(Msg.u32(9) + [1]))])
        refused("early end", [(Msg.fileOffer, offer(1, 1)), (Msg.fileEnd, Data(Msg.u32(9)))])
        refused("extra entry", [(Msg.fileOffer, offer(0, 1)), (Msg.fileEntry, entry("a", 0)), (Msg.fileEntry, entry("b", 0))])
        refused("short message", [(Msg.fileOffer, Data([1]))])

        let x = FileReceiver(root: root)
        let before = (try? fm.contentsOfDirectory(atPath: root.path).count) ?? -1
        _ = try? x.handle(Msg.fileOffer, offer(5, 1))
        _ = try? x.handle(Msg.fileEntry, entry("a", 5))
        check("stale id ignored", (try? x.handle(Msg.fileEnd, Data(Msg.u32(8)))) == FileReceiver.Event.none)
        check("abort", (try? x.handle(Msg.fileAbort, Data(Msg.u32(9) + [3]))) == .aborted(.cancelled))
        check("abort removes files", (try? fm.contentsOfDirectory(atPath: root.path).count) == before)

        let old = root.appendingPathComponent(UUID().uuidString), mine = root.appendingPathComponent("keep me")
        for u in [old, mine] {
            try? fm.createDirectory(at: u, withIntermediateDirectories: true)
            try? fm.setAttributes([.modificationDate: Date(timeIntervalSinceNow: -8 * 86_400)], ofItemAtPath: u.path)
        }
        FileReceiver.clean(root)
        check("old folder removed", !fm.fileExists(atPath: old.path))
        check("other folder kept", fm.fileExists(atPath: mine.path))
        check("recent folder kept", (try? fm.contentsOfDirectory(atPath: root.path).count) == before + 1)

        let quotaRoot = base.appendingPathComponent("quota")
        let first = FileReceiver(root: quotaRoot, storageLimit: 5)
        let next = FileReceiver(root: quotaRoot, storageLimit: 5)
        func quotaRefuses(_ size: UInt64) -> Bool {
            do { _ = try next.handle(Msg.fileOffer, offer(size, 1)); return false }
            catch { return (error as? FileProblem)?.reason == .storageLimit }
        }
        do {
            _ = try first.handle(Msg.fileOffer, offer(3, 1))
            check("active transfer reserves the receive directory", quotaRefuses(1))
            first.reset()
            _ = try next.handle(Msg.fileOffer, offer(3, 1))
            _ = try next.handle(Msg.fileEntry, entry("stored", 3))
            _ = try next.handle(Msg.fileData, Data(Msg.u32(9) + [1, 2, 3]))
            let saved = try next.handle(Msg.fileEnd, Data(Msg.u32(9)))
            check("counts completed bytes against quota", quotaRefuses(3))
            _ = try next.handle(Msg.fileOffer, offer(2, 1))
            next.reset()
            if case .finished(let urls) = saved {
                try fm.setAttributes([.modificationDate: Date(timeIntervalSinceNow: -8 * 86_400)],
                                     ofItemAtPath: urls[0].deletingLastPathComponent().path)
                check("expired transfers free quota", !quotaRefuses(5))
                next.reset()
            } else { check("quota transfer finished", false) }
        } catch { check("storage quota test", false) }

        let sparse = base.appendingPathComponent("huge")
        try? Data().write(to: sparse)
        truncate(sparse.path, off_t(FileLimit.total) + 1)
        do { _ = try FileSender.collect([sparse]); check("too big refused", false) }
        catch { check("too big reason", (error as? FileProblem)?.reason == .tooBig) }
        return ok
    }
}
