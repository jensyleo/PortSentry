import Foundation
import Darwin
import PortSentryCore

/// Installs / uninstalls the privileged capture daemon from the GUI, using the
/// native macOS admin authorization dialog (`osascript … with administrator
/// privileges`). No Terminal, no paid Apple account.
///
/// The daemon binary (`portsentryd`) is embedded in the app bundle; the install
/// step copies it to /Library/Application Support and registers the LaunchDaemon,
/// passing the real user's UID so the socket is owned by that user.
enum HelperInstaller {

    enum HelperError: LocalizedError {
        case daemonNotBundled
        case cancelled
        case failed(String)

        var errorDescription: String? {
            switch self {
            case .daemonNotBundled:
                return "The bundled daemon (portsentryd) was not found in the app. Rebuild the app."
            case .cancelled:
                return "Installation cancelled."
            case .failed(let m):
                return "Installation failed: \(m)"
            }
        }
    }

    static var isInstalled: Bool {
        FileManager.default.fileExists(atPath: HelperProtocol.daemonInstallPath)
    }

    /// True if a helper is installed but its binary differs from the one bundled
    /// in this app build (i.e. the daemon needs updating to match the app).
    static var isOutdated: Bool {
        guard isInstalled,
              let bundled = Bundle.main.url(forResource: "portsentryd", withExtension: nil),
              let bundledData = try? Data(contentsOf: bundled),
              let installedData = try? Data(contentsOf: URL(fileURLWithPath: HelperProtocol.daemonInstallPath))
        else { return false }
        return bundledData != installedData
    }

    /// Runs the install with an admin prompt. Safe to call from the main actor;
    /// the blocking work runs off the main thread.
    static func install() async throws {
        guard let daemon = Bundle.main.url(forResource: "portsentryd", withExtension: nil) else {
            throw HelperError.daemonNotBundled
        }
        let uid = getuid()
        try await runPrivileged(script: installScript(daemonPath: daemon.path, uid: uid))
    }

    static func uninstall() async throws {
        try await runPrivileged(script: uninstallScript())
    }

    // MARK: - Script bodies (executed as root)

    private static func installScript(daemonPath: String, uid: uid_t) -> String {
        """
        #!/bin/bash
        set -e
        DAEMON_SRC="\(daemonPath)"
        TARGET_UID="\(uid)"
        LABEL="\(HelperProtocol.launchDaemonLabel)"
        SUPPORT_DIR="/Library/Application Support/PortSentry"
        DAEMON_DEST="$SUPPORT_DIR/portsentryd"
        PLIST="/Library/LaunchDaemons/$LABEL.plist"

        mkdir -p "$SUPPORT_DIR"
        cp "$DAEMON_SRC" "$DAEMON_DEST"
        chown root:wheel "$DAEMON_DEST"
        chmod 755 "$DAEMON_DEST"

        cat > "$PLIST" <<PLIST_EOF
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
            <key>Label</key>
            <string>$LABEL</string>
            <key>ProgramArguments</key>
            <array>
                <string>$DAEMON_DEST</string>
                <string>--uid</string>
                <string>$TARGET_UID</string>
            </array>
            <key>RunAtLoad</key>
            <true/>
            <key>KeepAlive</key>
            <true/>
            <key>StandardErrorPath</key>
            <string>/var/log/portsentryd.log</string>
        </dict>
        </plist>
        PLIST_EOF

        chown root:wheel "$PLIST"
        chmod 644 "$PLIST"

        launchctl bootout system "$PLIST" 2>/dev/null || true
        launchctl bootstrap system "$PLIST"
        launchctl enable "system/$LABEL" 2>/dev/null || true
        """
    }

    private static func uninstallScript() -> String {
        """
        #!/bin/bash
        set -e
        LABEL="\(HelperProtocol.launchDaemonLabel)"
        PLIST="/Library/LaunchDaemons/$LABEL.plist"
        launchctl bootout system "$PLIST" 2>/dev/null || true
        rm -f "$PLIST"
        rm -f "/Library/Application Support/PortSentry/portsentryd"
        rmdir "/Library/Application Support/PortSentry" 2>/dev/null || true
        rm -f "/var/run/portsentry.sock"
        rm -f "/var/log/portsentryd.log"
        """
    }

    // MARK: - Privileged runner

    private static func runPrivileged(script: String) async throws {
        try await Task.detached(priority: .userInitiated) {
            // Write the root script to a temp file, then run it via the native
            // admin authorization dialog.
            let tmp = FileManager.default.temporaryDirectory
                .appendingPathComponent("portsentry-helper-\(UUID().uuidString).sh")
            try script.write(to: tmp, atomically: true, encoding: .utf8)
            defer { try? FileManager.default.removeItem(at: tmp) }

            let appleScript = "do shell script \"/bin/bash \\\"\(tmp.path)\\\"\" with administrator privileges"

            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            process.arguments = ["-e", appleScript]
            let errPipe = Pipe()
            process.standardError = errPipe
            process.standardOutput = Pipe()

            try process.run()
            process.waitUntilExit()

            if process.terminationStatus != 0 {
                let data = errPipe.fileHandleForReading.readDataToEndOfFile()
                let message = String(data: data, encoding: .utf8) ?? ""
                if message.contains("-128") || message.lowercased().contains("cancel") {
                    throw HelperError.cancelled
                }
                throw HelperError.failed(message.trimmingCharacters(in: .whitespacesAndNewlines))
            }
        }.value
    }
}
