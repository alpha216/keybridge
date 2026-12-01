import CryptoKit
import Foundation
import Security

// Downloads a release, checks it and swaps it in for the running app. Never on the main thread.
enum UpdateInstaller {
    struct Problem: Error { let text: String }

    static let releases = URL(string: "https://github.com/alpha216/keybridge/releases/download")!
    private static let archive = "KeyBridge-mac.zip", sums = "SHA256SUMS"
    private static let limit = 100 * 1024 * 1024

    // Returns once the new app is in place. base is only different in tests.
    static func install(_ version: String, over app: URL, installed: String, base: URL = releases,
                        requirement: SecRequirement? = ownRequirement()) throws {
        guard Updater.isNewer(version, than: installed) == true else { throw Problem(text: "더 새로운 버전이 아닙니다") }
        guard let requirement = requirement else { throw Problem(text: "현재 앱의 서명자를 확인할 수 없습니다. 릴리스 페이지에서 업데이트를 받으세요.") }
        let from = base.appendingPathComponent("v" + version)
        let list = String(decoding: try get(from.appendingPathComponent(sums)), as: UTF8.self)
        guard let wanted = digest(of: archive, in: list) else { throw Problem(text: "릴리스에 검사값이 없습니다") }
        let data = try get(from.appendingPathComponent(archive))
        guard SHA256.hash(data: data).map({ String(format: "%02x", $0) }).joined() == wanted else {
            throw Problem(text: "받은 파일이 손상됐습니다")
        }
        let fm = FileManager.default
        // On the same volume as the app, so that the swap is a rename.
        let work = try fm.url(for: .itemReplacementDirectory, in: .userDomainMask, appropriateFor: app, create: true)
        defer { try? fm.removeItem(at: work) }
        let zip = work.appendingPathComponent(archive), out = work.appendingPathComponent("out")
        try data.write(to: zip)
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/ditto")
        p.arguments = ["-x", "-k", zip.path, out.path]
        try p.run()
        p.waitUntilExit()
        guard p.terminationStatus == 0 else { throw Problem(text: "압축을 풀지 못했습니다") }
        let fresh = out.appendingPathComponent("KeyBridge.app")
        try check(fresh, version: version, requirement: requirement)
        _ = try fm.replaceItemAt(app, withItemAt: fresh)
    }

    static func check(_ app: URL, version: String, requirement: SecRequirement) throws {
        guard let plist = try? Data(contentsOf: app.appendingPathComponent("Contents/Info.plist")),
              let info = try? PropertyListSerialization.propertyList(from: plist, format: nil) as? [String: Any],
              info["CFBundleIdentifier"] as? String == "local.keybridge.server",
              info["CFBundleShortVersionString"] as? String == version else { throw Problem(text: "받은 앱의 버전이 다릅니다") }
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(app as CFURL, [], &code) == errSecSuccess, let c = code,
              SecStaticCodeCheckValidity(c, SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSStrictValidate), requirement) == errSecSuccess else {
            throw Problem(text: "받은 앱의 서명이 올바르지 않습니다")
        }
    }

    // What the running app is signed with. An update must carry the same signature, which also keeps the
    // permissions the user granted. nil for a local build: its signature changes every time.
    static func ownRequirement() -> SecRequirement? {
        var code: SecCode?, still: SecStaticCode?, requirement: SecRequirement?, text: CFString?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let c = code,
              SecCodeCopyStaticCode(c, [], &still) == errSecSuccess, let s = still,
              SecCodeCopyDesignatedRequirement(s, [], &requirement) == errSecSuccess, let r = requirement,
              SecRequirementCopyString(r, [], &text) == errSecSuccess, let t = text as String?,
              t.contains("certificate") else { return nil }
        return r
    }

    // Lines as sha256sum writes them.
    static func digest(of name: String, in list: String) -> String? {
        for line in list.split(whereSeparator: { $0.isNewline }) {
            let parts = line.split(separator: " ", omittingEmptySubsequences: true)
            guard parts.count == 2, parts[1] == name || parts[1] == "*" + name else { continue }
            let hex = parts[0].lowercased()
            return hex.count == 64 && hex.allSatisfy { $0.isHexDigit } ? hex : nil
        }
        return nil
    }

    private static func get(_ url: URL) throws -> Data {
        var result: Data?, status = 0
        let wait = DispatchSemaphore(value: 0)
        let task = URLSession(configuration: .ephemeral).dataTask(with: URLRequest(url: url, timeoutInterval: 60)) { data, response, _ in
            result = data
            status = (response as? HTTPURLResponse)?.statusCode ?? (url.isFileURL && data != nil ? 200 : 0)
            wait.signal()
        }
        task.resume()
        wait.wait()
        guard status == 200, let d = result, d.count <= limit else { throw Problem(text: "내려받지 못했습니다") }
        return d
    }

    // Opens the app again once this process is gone.
    static func relaunch(_ app: URL) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/sh")
        p.arguments = ["-c", "while /bin/kill -0 \"$0\" 2>/dev/null; do /bin/sleep 0.2; done; /usr/bin/open \"$1\"",
                       String(ProcessInfo.processInfo.processIdentifier), app.path]
        try? p.run()
    }

    static func selfTest() -> Bool {
        let h = String(repeating: "Ab", count: 32)
        let checks: [(String, Bool)] = [
            ("digest", digest(of: "a.zip", in: "x  b\n\(h)  a.zip\n") == h.lowercased()),
            ("binary mark", digest(of: "a.zip", in: "\(h) *a.zip\r\n") == h.lowercased()),
            ("other file", digest(of: "a.zip", in: "\(h)  ba.zip") == nil),
            ("short digest", digest(of: "a.zip", in: "abcd  a.zip") == nil),
            ("not hex", digest(of: "a.zip", in: String(repeating: "zz", count: 32) + "  a.zip") == nil),
        ]
        for (name, ok) in checks where !ok { print("installer test failed: \(name)") }
        let noSigner: Bool
        do {
            let missing = URL(fileURLWithPath: "/nonexistent/keybridge-update")
            try install("9.0.0", over: missing, installed: "0.0.1", base: missing, requirement: nil)
            noSigner = false
        } catch {
            noSigner = (error as? Problem)?.text.hasPrefix("현재 앱의 서명자를 확인할 수 없습니다.") == true
        }
        if !noSigner { print("installer test failed: unavailable signer") }
        return noSigner && checks.allSatisfy { $0.1 }
    }
}
