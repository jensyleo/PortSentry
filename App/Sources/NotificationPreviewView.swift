import SwiftUI
import PortSentryCore

/// Settings ▸ Preview: every notice Port Sentry can raise, with one button per
/// situation. Each button puts a REAL banner on screen (through the chosen style,
/// appearance and icon) without touching the table, the history or the rules —
/// so a change can be judged where it matters, in the notification itself.
struct NotificationPreviewView: View {
    @Environment(AppModel.self) private var model
    /// Sends the user to the Notifications tab to change this notice's icon.
    var editIcons: () -> Void = {}

    private struct Scenario: Identifiable {
        let id = UUID()
        let label: String
        let event: IncomingEvent
        var notes: [String] = []
    }

    private func attempt(port: Int, service: String?, flags: String = "SYN", severity: Severity = .info,
                         detail: String? = nil, process: String? = nil) -> IncomingEvent {
        IncomingEvent(
            srcIP: "203.0.113.45", srcPort: 51724, dstIP: "192.168.1.20", dstPort: port,
            proto: .tcp, action: .attempt, severity: severity, source: .packetCapture,
            detail: detail, service: service, hostname: "scanner.example.net",
            processName: process, pid: process == nil ? nil : 412, user: process == nil ? nil : "root",
            ipCategory: "Public", tcpFlags: flags
        )
    }

    private func scenarios(for kind: NotificationKind) -> [Scenario] {
        switch kind {
        case .connection:
            return [
                .init(label: "Normal", event: attempt(port: 22, service: "SSH", process: "sshd")),
                .init(label: "Closed port", event: attempt(port: 9999, service: nil)),
                .init(label: "With repeats", event: attempt(port: 22, service: "SSH", process: "sshd"),
                      notes: ["+4 repeats of this connection"]),
                .init(label: "After a burst", event: attempt(port: 443, service: "HTTPS"),
                      notes: ["+37 other attempts not notified (see table)"]),
            ]
        case .scanProbe:
            return [
                ("NULL", "NONE", "NULL scan (no flags)"),
                ("FIN", "FIN", "FIN scan (FIN without ACK)"),
                ("XMAS", "FIN+PSH+URG", "XMAS scan (FIN+PSH+URG)"),
                ("SYN+FIN", "SYN+FIN", "SYN+FIN"),
            ].map { label, flags, probe in
                Scenario(label: label, event: attempt(port: 80, service: "HTTP", flags: flags,
                                                      severity: .warning, detail: "Scan probe: \(probe)"))
            }
        }
    }

    var body: some View {
        Form {
            ForEach(NotificationKind.allCases) { kind in
                Section {
                    HStack(spacing: 10) {
                        Group {
                            if model.alerts.iconOverrides.override(for: kind.rawValue, in: AlertCenter.category) == nil,
                               let art = NotificationKind.artwork(accepted: kind == .connection) {
                                Image(nsImage: art).resizable().aspectRatio(contentMode: .fit)
                            } else {
                                Image(systemName: icon(for: kind))
                                    .resizable().aspectRatio(contentMode: .fit)
                                    .foregroundStyle(kind == .scanProbe ? .orange : .accentColor)
                            }
                        }
                        .frame(width: 32, height: 32)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(kind.title)
                            if !model.isEnabled(kind) {
                                Text("Switched off — the preview still shows it")
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                        }
                        Spacer()
                        Button { editIcons() } label: { Image(systemName: "pencil") }
                            .buttonStyle(.borderless)
                            .help("Edit this notice's icon in Notifications")
                    }
                    HStack {
                        ForEach(scenarios(for: kind)) { scenario in
                            Button(scenario.label) {
                                model.previewNotification(scenario.event, notes: scenario.notes)
                            }
                            .controlSize(.small)
                        }
                        Spacer()
                    }
                }
            }
            Section {
                Text("Each button shows a real banner (or system notification, per the Alerts tab). It changes nothing on this Mac, is not recorded, and ignores the repeat and burst rules.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
    }

    private func icon(for kind: NotificationKind) -> String {
        if case .symbol(let name)? = model.alerts.iconOverrides.override(for: kind.rawValue, in: AlertCenter.category),
           NSImage(systemSymbolName: name, accessibilityDescription: nil) != nil { return name }
        return kind.defaultSymbol
    }
}
