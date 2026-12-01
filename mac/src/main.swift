import AppKit
import Foundation

struct Config: Codable {
    var port: UInt16 = 24900
    var edge: Int = 1            // 0 left, 1 right, 2 top, 3 bottom
    var code: String = KBCrypto.newCode()

    static let directory = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        .appendingPathComponent("KeyBridge")
    private static let file = directory.appendingPathComponent("config.json")

    static func load() -> Config {
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                 attributes: [.posixPermissions: 0o700])
        if let d = try? Data(contentsOf: file), let c = try? JSONDecoder().decode(Config.self, from: d),
           (0...3).contains(c.edge), c.port > 0 { return c }
        let c = Config()
        c.save()
        return c
    }

    func save() {
        guard let d = try? JSONEncoder().encode(self) else { return }
        try? d.write(to: Config.file, options: .atomic)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: Config.file.path)
    }
}

final class ClipboardSync {
    private let board = NSPasteboard.general
    private var count = NSPasteboard.general.changeCount
    private let send: (String) -> Void
    private let filesAvailable: () -> Bool
    private var files: (urls: [URL], count: Int)?      // copied, not sent yet
    private static let privateTypes = ["org.nspasteboard.ConcealedType", "org.nspasteboard.TransientType"]

    init(filesAvailable: @escaping () -> Bool, send: @escaping (String) -> Void) {
        self.filesAvailable = filesAvailable
        self.send = send
    }

    func poll() {
        guard board.changeCount != count else { return }
        count = board.changeCount
        files = nil
        let types = (board.types ?? []).map { $0.rawValue }
        if types.contains(where: { ClipboardSync.privateTypes.contains($0) }) { return }   // password managers
        let options: [NSPasteboard.ReadingOptionKey: Any] = [.urlReadingFileURLsOnly: true]
        if let urls = board.readObjects(forClasses: [NSURL.self], options: options) as? [URL], !urls.isEmpty {
            files = (urls, count)
            if filesAvailable() { return }            // otherwise the names still go over as text
        }
        if let s = board.string(forType: .string), !s.isEmpty, s.utf8.count <= 1024 * 1024 { send(s) }
    }

    func receive(_ text: String) {
        board.clearContents()
        board.setString(text, forType: .string)
        count = board.changeCount
        files = nil
    }

    var changeCount: Int { board.changeCount }

    // Each copy is handed out once.
    func takeFiles() -> (urls: [URL], count: Int)? {
        poll()
        defer { files = nil }
        return files
    }

    // After the connection broke, unless something else was copied since.
    func giveBack(_ f: (urls: [URL], count: Int)) { if board.changeCount == f.count { files = f } }

    func receive(_ urls: [URL]) {
        board.clearContents()
        board.writeObjects(urls as [NSURL])
        count = board.changeCount
        files = nil
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private let config = Config.load()
    private let server = Server(devices: DeviceStore(Config.directory.appendingPathComponent("devices.json")))
    private let pairPanel = PairPanel()
    private var pairGate = PairGate()
    private let caps = CapsRemap()
    private let updater = Updater()
    private lazy var input = InputController(server: server, caps: caps, config: config)
    private lazy var clipboard = ClipboardSync(filesAvailable: { [weak self] in self?.files.available ?? false },
                                               send: { [weak self] text in self?.server.send(Msg.clip, Array(text.utf8)) })
    private let files = FileShare(root: FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
        .appendingPathComponent("KeyBridge/Received"))
    private var boardAtOffer = 0
    private var item: NSStatusItem!
    private var signals: [DispatchSourceSignal] = []

    func applicationDidFinishLaunching(_ notification: Notification) {
        caps.disable()                // clean up after a crash
        item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        let menu = NSMenu()
        menu.delegate = self
        item.menu = menu

        server.onPair = { [weak self] r in self?.pair(r) }
        server.onPairGone = { [weak self] token in self?.pairPanel.withdraw(token) }
        server.onChange = { [weak self] in self?.refresh() }
        server.onDisconnect = { [weak self] in
            self?.input.leave()
            self?.input.touchReady = false
            self?.input.mediaReady = false
            self?.files.detach()
        }
        server.onMessage = { [weak self] type, body in
            if type == Msg.ret { self?.input.returned(body) }
            if type == Msg.touchReady { self?.input.touchReady = true }
            if type == Msg.mediaReady { self?.input.mediaReady = true }
            if type == Msg.clip { self?.clipboard.receive(String(decoding: body, as: UTF8.self)) }
        }
        input.onChange = { [weak self] in self?.refresh() }
        server.onFiles = { [weak self] channel in self?.files.attach(channel) }
        files.onChange = { [weak self] in self?.refresh() }
        files.onStarted = { [weak self] in self?.boardAtOffer = self?.clipboard.changeCount ?? 0 }
        files.onReceived = { [weak self] urls in
            // Something newer was copied while the files were on their way: leave it alone.
            if let self = self, self.clipboard.changeCount == self.boardAtOffer { self.clipboard.receive(urls) }
        }
        input.onEnter = { [weak self] in DispatchQueue.main.async { self?.sendFiles() } }   // not inside the event tap
        server.start(port: config.port, code: config.code)

        _ = AXIsProcessTrustedWithOptions(["AXTrustedCheckOptionPrompt": true] as CFDictionary)
        _ = CGRequestListenEventAccess()
        _ = clipboard                 // start from the current contents
        every(0.5) { [weak self] in self?.clipboard.poll() }
        every(1) { [weak self] in self?.heartbeat() }
        updater.onChange = { [weak self] in self?.refresh() }
        updater.onInstalled = {
            UpdateInstaller.relaunch(Bundle.main.bundleURL)
            NSApp.terminate(nil)
        }
        updater.onProblem = { [weak self] in self?.updateFailed($0) }
        updater.check()
        every(6 * 3600) { [weak self] in self?.updater.check() }
        LoginItem.enableOnFirstRun()

        let center = NSWorkspace.shared.notificationCenter
        for name in [NSWorkspace.screensDidSleepNotification, NSWorkspace.willSleepNotification,
                     NSWorkspace.sessionDidResignActiveNotification] {
            center.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in self?.input.leave() }
        }
        for s in [SIGINT, SIGTERM] {
            signal(s, SIG_IGN)
            let source = DispatchSource.makeSignalSource(signal: s, queue: .main)
            source.setEventHandler { NSApp.terminate(nil) }
            source.resume()
            signals.append(source)
        }
        refresh()
    }

    func applicationWillTerminate(_ notification: Notification) {
        input.leave()
        caps.disableNow()
    }

    private func every(_ seconds: TimeInterval, _ body: @escaping () -> Void) {
        let t = Timer(timeInterval: seconds, repeats: true) { _ in body() }
        RunLoop.main.add(t, forMode: .common)
    }

    private func pair(_ r: PairRequest) {
        if pairPanel.isOpen { r.answer(.busy); return }
        if pairGate.blocks(r.address, at: Date()) { r.answer(.denied); return }
        pairPanel.show(PairRequest(token: r.token, id: r.id, name: r.name, address: r.address, number: r.number) { [weak self] refusal in
            if refusal == .denied { self?.pairGate.refuse(r.address, at: Date()) }
            r.answer(refusal)
        })
    }

    private func sendFiles() {
        guard files.available, let copied = clipboard.takeFiles() else { return }
        files.send(copied.urls) { [weak self] outcome in
            if outcome == .lost { self?.clipboard.giveBack(copied) }
        }
    }

    private func heartbeat() {
        if !input.running, input.start() { refresh() }
        guard let peer = server.peer else { return }
        peer.send(Msg.ping)
        if Date().timeIntervalSince(peer.lastReceived) > 3.5 { peer.close() }   // closing brings control back
    }

    private func refresh() {
        let state = !input.running ? "⌨︎!" : input.remote ? "⌨︎→" : server.peer != nil ? "⌨︎●" : "⌨︎"
        item.button?.title = state + (files.busy ? "⇅" : "") + (updater.isAvailable ? "↑" : "")
    }

    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.removeAllItems()
        func info(_ s: String) { menu.addItem(NSMenuItem(title: s, action: nil, keyEquivalent: "")) }
        func action(_ s: String, _ sel: Selector) {
            let i = NSMenuItem(title: s, action: sel, keyEquivalent: "")
            i.target = self
            menu.addItem(i)
        }
        if !input.running { info("손쉬운 사용과 입력 모니터링 권한이 필요합니다") }
        if let p = server.problem { info(p) }
        info(server.peer.map { "연결됨: \($0.name)" } ?? "Windows 연결을 기다리는 중")
        if let s = files.status { action("\(s) (누르면 취소)", #selector(cancelFiles)) }
        else if let m = files.message { info(m) }
        info("주소: \(ProcessInfo.processInfo.hostName)")
        for a in addresses() { info("주소: \(a)") }
        info("포트: \(config.port)")
        let unsaved = server.devices.unsavedRemovals
        let devices = server.devices.devices.merging(unsaved) { active, _ in active }
        if !devices.isEmpty {
            let allowed = NSMenuItem(title: "허용한 PC", action: nil, keyEquivalent: "")
            let sub = NSMenu()
            for (hex, d) in devices.sorted(by: { $0.value.name < $1.value.name }) {
                let title = unsaved[hex] == nil ? "\(d.name) 해제" : "\(d.name) 해제 저장 다시 시도"
                let i = NSMenuItem(title: title, action: #selector(forgetDevice(_:)), keyEquivalent: "")
                i.target = self
                i.representedObject = hex
                sub.addItem(i)
            }
            allowed.submenu = sub
            menu.addItem(allowed)
        }
        info("돌아오기: ⌃⌥⌘Esc")
        menu.addItem(.separator())
        let names = ["왼쪽", "오른쪽", "위", "아래"]
        for (n, name) in names.enumerated() {
            let i = NSMenuItem(title: "Windows 위치: \(name)", action: #selector(setEdge(_:)), keyEquivalent: "")
            i.target = self
            i.tag = n
            i.state = n == config.edge ? .on : .off
            menu.addItem(i)
        }
        menu.addItem(.separator())
        info("버전: \(Updater.installed)")
        switch updater.state {
        case .available(let v): action("\(v) 버전으로 업데이트하고 다시 시작", #selector(installUpdate))
        case .installing(let v): info("\(v) 버전 설치 중")
        case .checking: info("업데이트 확인 중")
        case .current: action("최신 버전입니다. 다시 확인", #selector(checkUpdate))
        case .failed: action("업데이트를 확인하지 못했습니다. 다시 확인", #selector(checkUpdate))
        case .unknown: action("업데이트 확인", #selector(checkUpdate))
        }
        if TouchReader.supported {
            let touch = NSMenuItem(title: "트랙패드 제스처를 Windows로 보내기", action: #selector(toggleTouch), keyEquivalent: "")
            touch.target = self
            touch.state = input.touchEnabled ? .on : .off
            menu.addItem(touch)
            if server.peer != nil, !input.touchReady { info("이 Windows는 트랙패드 제스처를 지원하지 않습니다") }
        }
        let login = NSMenuItem(title: "로그인할 때 자동으로 실행", action: #selector(toggleLogin), keyEquivalent: "")
        login.target = self
        login.state = LoginItem.isOn ? .on : .off
        menu.addItem(login)
        if LoginItem.needsApproval { action("시스템 설정에서 자동 실행 허용하기...", #selector(openLoginSettings)) }
        menu.addItem(.separator())
        action("권한 설정 열기", #selector(openPrivacy))
        action("종료", #selector(quit))
    }

    private func addresses() -> [String] {
        var result: [String] = []
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0 else { return [] }
        defer { freeifaddrs(head) }
        var next = head
        while let p = next {
            let a = p.pointee
            next = a.ifa_next
            guard let sa = a.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET),
                  a.ifa_flags & UInt32(IFF_LOOPBACK) == 0 else { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(sa, socklen_t(sa.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                result.append(String(cString: host))
            }
        }
        return result
    }

    @objc private func forgetDevice(_ sender: NSMenuItem) {
        guard let hex = sender.representedObject as? String, !server.forget(hex) else { return }
        let a = NSAlert()
        a.messageText = "장치 해제를 저장하지 못했습니다."
        a.informativeText = "현재 앱에서는 이 장치의 연결을 차단했습니다. 앱을 종료하기 전에 장치 메뉴에서 해제 저장을 다시 시도하세요."
        NSApp.activate(ignoringOtherApps: true)
        a.runModal()
    }

    @objc private func setEdge(_ sender: NSMenuItem) {
        var c = config
        c.edge = sender.tag
        c.save()
        let a = NSAlert()
        a.messageText = "KeyBridge를 다시 실행하면 적용됩니다."
        a.runModal()
    }

    @objc private func openPrivacy() {
        NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility")!)
    }

    @objc private func toggleTouch() { input.touchEnabled.toggle() }

    @objc private func cancelFiles() { files.cancel() }

    @objc private func checkUpdate() { updater.check() }

    @objc private func installUpdate() {
        // A copy that is not in /Applications is a local build.
        guard Bundle.main.bundlePath == "/Applications/KeyBridge.app" else { NSWorkspace.shared.open(Updater.page); return }
        updater.install()
    }

    private func updateFailed(_ problem: String) {
        let a = NSAlert()
        a.messageText = "업데이트하지 못했습니다."
        a.informativeText = problem
        a.addButton(withTitle: "확인")
        a.addButton(withTitle: "릴리스 페이지 열기")
        NSApp.activate(ignoringOtherApps: true)
        if a.runModal() == .alertSecondButtonReturn { NSWorkspace.shared.open(Updater.page) }
    }

    @objc private func openLoginSettings() { LoginItem.openSettings() }

    @objc private func toggleLogin() {
        guard let problem = LoginItem.set(!LoginItem.isOn) else { return }
        let a = NSAlert()
        a.messageText = "자동 실행을 바꾸지 못했습니다."
        a.informativeText = problem
        a.runModal()
    }

    @objc private func quit() { NSApp.terminate(nil) }
}

if CommandLine.arguments.contains("--selftest") {
    let ok = [KBCrypto.selfTest(), Updater.selfTest(), FileTests.run(), TouchTests.run(), MediaTests.run(), UpdateInstaller.selfTest(),
              PairingTests.run(), ConnectionLimits.selfTest()].allSatisfy { $0 }
    print(ok ? "selftest OK" : "selftest FAILED")
    exit(ok ? 0 : 1)
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.accessory)
app.run()
