import Foundation

// Asks GitHub whether a newer release exists, and installs it when the user says so. Main thread only.
final class Updater {
    enum State: Equatable { case unknown, checking, current, available(String), installing(String), failed }

    static let page = URL(string: "https://github.com/alpha216/keybridge/releases/latest")!
    private static let api = URL(string: "https://api.github.com/repos/alpha216/keybridge/releases/latest")!

    static var installed: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0"
    }

    private let session = URLSession(configuration: .ephemeral)
    private(set) var state = State.unknown
    var onChange: (() -> Void)?
    var onInstalled: (() -> Void)?
    var onProblem: ((String) -> Void)?

    var isAvailable: Bool { if case .available = state { return true } else { return false } }

    func check() {
        if state == .checking { return }
        if case .installing = state { return }
        let before = state
        set(.checking)
        var request = URLRequest(url: Updater.api, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 15)
        request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        request.setValue("KeyBridge", forHTTPHeaderField: "User-Agent")
        session.dataTask(with: request) { [weak self] data, response, _ in
            let status = (response as? HTTPURLResponse)?.statusCode ?? 0
            let next = Updater.result(status: status, data: data, installed: Updater.installed)
            DispatchQueue.main.async {
                // Being offline must not hide an update that was already found.
                if next == .failed, case .available = before { self?.set(before) } else { self?.set(next) }
            }
        }.resume()
    }

    func install() {
        guard case .available(let version) = state else { return }
        set(.installing(version))
        let app = Bundle.main.bundleURL, installed = Updater.installed
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            var problem: String?
            do { try UpdateInstaller.install(version, over: app, installed: installed) }
            catch let p as UpdateInstaller.Problem { problem = p.text }
            catch { problem = error.localizedDescription }
            DispatchQueue.main.async {
                if let p = problem {
                    self?.set(.available(version))
                    self?.onProblem?(p)
                } else { self?.onInstalled?() }
            }
        }
    }

    private func set(_ s: State) {
        state = s
        onChange?()
    }

    static func result(status: Int, data: Data?, installed: String) -> State {
        guard status == 200, let data = data,
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let tag = json["tag_name"] as? String,
              let newer = isNewer(tag, than: installed) else { return .failed }
        return newer ? .available(tag.hasPrefix("v") ? String(tag.dropFirst()) : tag) : .current
    }

    // nil when either side is not a plain dotted version.
    static func isNewer(_ a: String, than b: String) -> Bool? {
        func parts(_ s: String) -> [UInt]? {
            let text = s.hasPrefix("v") ? s.dropFirst() : s[...]
            let fields = text.split(separator: ".", omittingEmptySubsequences: false)
            let numbers = fields.compactMap { f in f.allSatisfy { $0.isASCII && $0.isNumber } ? UInt(f) : nil }
            return numbers.count == fields.count ? numbers : nil
        }
        guard var x = parts(a), var y = parts(b) else { return nil }
        while x.count < y.count { x.append(0) }
        while y.count < x.count { y.append(0) }
        return y.lexicographicallyPrecedes(x)
    }
}

extension Updater {
    static func selfTest() -> Bool {
        func r(_ tag: String, _ status: Int = 200) -> State {
            result(status: status, data: Data("{\"tag_name\":\"\(tag)\"}".utf8), installed: "0.2.0")
        }
        let checks: [(String, Bool)] = [
            ("newer", isNewer("v0.3.0", than: "0.2.0") == true),
            ("numeric, not text", isNewer("0.10.0", than: "0.9.9") == true),
            ("same", isNewer("v0.2.0", than: "0.2.0") == false),
            ("padded", isNewer("0.2", than: "0.2.0") == false),
            ("older", isNewer("0.1.9", than: "0.2.0") == false),
            ("garbage", isNewer("nightly", than: "0.2.0") == nil),
            ("empty part", isNewer("1..2", than: "0.2.0") == nil),
            ("negative part", isNewer("1.-2", than: "0.2.0") == nil),
            ("available", r("v0.3.0") == .available("0.3.0")),
            ("current", r("v0.2.0") == .current),
            ("no release", r("v9.0.0", 404) == .failed),
            ("bad json", result(status: 200, data: Data("x".utf8), installed: "0.2.0") == .failed),
        ]
        for (name, ok) in checks where !ok { print("updater test failed: \(name)") }
        return checks.allSatisfy { $0.1 }
    }
}
