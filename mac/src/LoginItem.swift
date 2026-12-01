import Foundation
import ServiceManagement

// Starts the app when the user logs in.
enum LoginItem {
    private static let service = SMAppService.mainApp
    private static let decided = "loginItemDecided"

    static var isOn: Bool { service.status == .enabled }
    static var needsApproval: Bool { service.status == .requiresApproval }

    // Turned on once, and only for the installed copy, so a later choice by the user is kept.
    static func enableOnFirstRun() {
        guard Bundle.main.bundlePath == "/Applications/KeyBridge.app",
              !UserDefaults.standard.bool(forKey: decided) else { return }
        _ = set(true)
    }

    // Returns the reason when it did not work.
    static func set(_ on: Bool) -> String? {
        do {
            if on { try service.register() } else { try service.unregister() }
        } catch {
            if !(on && needsApproval) { return error.localizedDescription }
        }
        UserDefaults.standard.set(true, forKey: decided)
        return nil
    }

    static func openSettings() { SMAppService.openSystemSettingsLoginItems() }
}
