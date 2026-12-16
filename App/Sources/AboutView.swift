import SwiftUI

/// Custom "About Port Sentry" window, replacing macOS's auto-generated panel
/// (which only shows name, version and copyright) with one that says what the
/// app is.
struct AboutView: View {
    private var version: String {
        Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "—"
    }

    var body: some View {
        VStack(spacing: 12) {
            Image(nsImage: NSApplication.shared.applicationIconImage ?? NSImage())
                .resizable()
                .frame(width: 96, height: 96)
            Text("Port Sentry")
                .font(.title2.bold())
            Text("Version \(version)")
                .font(.callout)
                .foregroundStyle(.secondary)
            Text("A macOS app that watches for inbound network connection attempts and tells you who is knocking: the remote address, the port and service being targeted, and the local process that owns it. It only observes — it never blocks or changes any traffic.\n\nCapture runs in a small privileged helper so the app itself never runs as root. Everything stays on this Mac, apart from optional reverse-DNS lookups of source addresses.")
                .font(.callout)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 400)
                .fixedSize(horizontal: false, vertical: true)
            Text("Copyright © 2026 Jensy Leonardo Martínez Cruz. Free software under the GNU General Public License v3.0 or later. It comes with ABSOLUTELY NO WARRANTY.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 400)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(32)
        .frame(width: 460)
        .safeAreaInset(edge: .bottom, spacing: 0) { DoneFooter() }
    }
}
