import AppKit

/// Uninstall options: the app, the privileged helper, or both at once.
///
/// "App" removes the app's local data (SQLite history), preferences, saved
/// state, caches and TCC grants, then moves the bundle to the Trash. "Helper"
/// removes only the capture daemon. "Both" does everything.
@MainActor
enum Uninstaller {

    enum Scope {
        case app, helper, both
    }

    /// Asks which parts to remove (app + helper, app only, or helper only).
    static func chooseAndUninstall(model: AppModel) {
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "Uninstall Port Sentry"
        alert.informativeText = """
        Choose what to remove:

        • App and Helper — everything: the app, the capture helper (daemon), \
        event history, preferences, caches and permissions.
        • App Only — the app and its local data. The capture helper stays \
        installed.
        • Helper Only — just the capture daemon; the app keeps working but \
        cannot capture until the helper is installed again.

        Removing the helper asks for your administrator password.
        """
        alert.addButton(withTitle: "App and Helper")
        alert.addButton(withTitle: "App Only")
        alert.addButton(withTitle: "Helper Only")
        alert.addButton(withTitle: "Cancel")
        switch alert.runModal() {
        case .alertFirstButtonReturn:  confirmAndUninstall(scope: .both, model: model)
        case .alertSecondButtonReturn: confirmAndUninstall(scope: .app, model: model)
        case .alertThirdButtonReturn:  confirmAndUninstall(scope: .helper, model: model)
        default: break
        }
    }

    static func confirmAndUninstall(scope: Scope, model: AppModel) {
        let alert = NSAlert()
        alert.alertStyle = .critical
        switch scope {
        case .both:
            alert.messageText = "Uninstall the app and the helper?"
            alert.informativeText = """
            This will move Port Sentry to the Trash and remove everything it leaves \
            on this Mac: the capture helper (daemon), the local event history, \
            preferences, saved state, caches and its Privacy & Security permissions. \
            Removing the helper asks for your administrator password. This cannot be undone.
            """
            alert.addButton(withTitle: "Uninstall Both")
        case .app:
            alert.messageText = "Uninstall the app only?"
            alert.informativeText = """
            This will move Port Sentry to the Trash and remove its local event history, \
            preferences, saved state, caches and permissions. The capture helper \
            (daemon) stays installed and keeps running until you remove it. \
            This cannot be undone.
            """
            alert.addButton(withTitle: "Uninstall App")
        case .helper:
            alert.messageText = "Uninstall the capture helper?"
            alert.informativeText = """
            This removes the capture daemon (administrator password required). \
            Port Sentry stays installed but cannot capture until the helper is \
            installed again.
            """
            alert.addButton(withTitle: "Uninstall Helper")
        }
        alert.addButton(withTitle: "Cancel")
        guard alert.runModal() == .alertFirstButtonReturn else { return }

        switch scope {
        case .helper: model.uninstallHelper()
        case .app:    Task { await perform(removeHelper: false) }
        case .both:   Task { await perform(removeHelper: true) }
        }
    }

    private static func perform(removeHelper: Bool) async {
        // 1. Remove the privileged helper first (admin prompt). Continue even if
        //    it fails, so the rest of the cleanup still runs.
        if removeHelper, HelperInstaller.isInstalled {
            try? await HelperInstaller.uninstall()
        }

        let bundleID = Bundle.main.bundleIdentifier ?? "com.jensyleo.portsentry"
        let home = FileManager.default.homeDirectoryForCurrentUser
        let fm = FileManager.default

        // 2. Reset Privacy & Security (TCC) grants.
        runToCompletion("/usr/bin/tccutil", ["reset", "All", bundleID])

        // 3. Local data, saved state and caches.
        for path in ["Library/Application Support/PortSentry",
                     "Library/Saved Application State/\(bundleID).savedState",
                     "Library/Caches/\(bundleID)",
                     "Library/HTTPStorages/\(bundleID)"] {
            try? fm.removeItem(at: home.appendingPathComponent(path))
        }

        // 4. Preferences: delete AFTER we quit (cfprefsd flushes on termination,
        //    so an in-process delete would be recreated). A detached shell waits
        //    for quit, then clears the domain and the .plist.
        let prefsCleanup = """
        sleep 2
        /usr/bin/defaults delete \(bundleID) 2>/dev/null
        /bin/rm -f "$HOME/Library/Preferences/\(bundleID).plist"
        """
        let sh = Process()
        sh.executableURL = URL(fileURLWithPath: "/bin/sh")
        sh.arguments = ["-c", prefsCleanup]
        try? sh.run()   // detached — outlives us

        // 5. Move the app bundle to the Trash.
        try? fm.trashItem(at: Bundle.main.bundleURL, resultingItemURL: nil)

        // 6. Quit (lets the detached prefs cleanup finish).
        NSApp.terminate(nil)
    }

    private static func runToCompletion(_ launchPath: String, _ arguments: [String]) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: launchPath)
        process.arguments = arguments
        try? process.run()
        process.waitUntilExit()
    }
}
