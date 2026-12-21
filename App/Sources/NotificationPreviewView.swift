import SwiftUI
import SignalCore
import PortSentryCore

/// Settings ▸ Preview: shows how any notification looks without waiting for the traffic.
/// Every notification of a module is listed with its picture as it will really be drawn and
/// one button per situation. Pressing one puts a real banner on screen — through the chosen
/// style, appearance and icon — without touching the table, the history or the rules.
struct NotificationPreviewView: View {
    @Environment(AppModel.self) private var model
    /// Sends the user to the Notifications tab, on this module's icons.
    var editIcons: (NoticeModule, NoticeEvent?) -> Void = { _, _ in }
    @State private var selection: NoticeModule = .tcp

    private struct Scenario: Identifiable {
        let id = UUID()
        let label: String
        let event: IncomingEvent
        var notes: [String] = []
    }

    private func scenarios(for notice: NoticeEvent) -> [Scenario] {
        let base = notice.sample
        switch notice {
        case .tcpScanProbe:
            return [
                ("NULL", "NONE", "NULL scan (no flags)"),
                ("FIN", "FIN", "FIN scan (FIN without ACK)"),
                ("XMAS", "FIN+PSH+URG", "XMAS scan (FIN+PSH+URG)"),
                ("SYN+FIN", "SYN+FIN", "SYN+FIN"),
            ].map { label, flags, probe in
                Scenario(label: label, event: copy(base, flags: flags, detail: "Scan probe: \(probe)"))
            }
        case .icmpInformational:
            return [Scenario(label: "Destination unreachable", event: base)]
        default:
            return [
                Scenario(label: "Normal", event: base),
                Scenario(label: "With repeats", event: base, notes: ["+4 repeats of this connection"]),
                Scenario(label: "After a burst", event: base, notes: ["+37 other attempts not notified (see table)"]),
            ]
        }
    }

    private func copy(_ e: IncomingEvent, flags: String, detail: String) -> IncomingEvent {
        IncomingEvent(srcIP: e.srcIP, srcPort: e.srcPort, dstIP: e.dstIP, dstPort: e.dstPort, proto: e.proto,
                      action: e.action, severity: e.severity, source: e.source, detail: detail,
                      service: e.service, hostname: e.hostname, processName: e.processName,
                      pid: e.pid, user: e.user, ipCategory: e.ipCategory, tcpFlags: flags)
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Picker("Module", selection: $selection) {
                    ForEach(NoticeModule.allCases) { Text($0.rawValue).tag($0) }
                }
                .frame(maxWidth: 260)
                Spacer()
                Button { editIcons(selection, nil) } label: { Label("Edit icons in Notifications", systemImage: "pencil") }
                    .controlSize(.small)
                    .help("Opens this module's icons in the Notifications tab, where they are chosen")
            }
            .padding([.horizontal, .top])

            Form {
                Section {
                    ForEach(selection.events) { notice in row(for: notice) }
                } footer: {
                    Text("Each button shows a real banner (or system notification, per the Alerts tab). It does not change anything on this Mac, is not recorded, ignores the repeat and burst rules, and shows even for a notification that is switched off.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            .formStyle(.grouped)
        }
    }

    private func row(for notice: NoticeEvent) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 10) {
                icon(for: notice).frame(width: 32, height: 32)
                VStack(alignment: .leading, spacing: 2) {
                    Text(notice.title)
                    if !model.isEnabled(notice) || !model.isEnabled(notice.module) {
                        Text("Switched off — the preview still shows it").font(.caption).foregroundStyle(.secondary)
                    }
                }
                Spacer()
                Button { editIcons(notice.module, notice) } label: { Image(systemName: "pencil") }
                    .buttonStyle(.borderless)
                    .help("Edit this notification's icon in Notifications")
            }
            HStack {
                ForEach(scenarios(for: notice)) { scenario in
                    Button(scenario.label) { model.previewNotification(scenario.event, notes: scenario.notes) }
                        .controlSize(.small)
                }
                Spacer()
            }
        }
    }

    @ViewBuilder private func icon(for notice: NoticeEvent) -> some View {
        switch model.alerts.iconOverrides.override(for: notice.rawValue, in: notice.module.category) {
        case .symbol(let name) where NSImage(systemSymbolName: name, accessibilityDescription: nil) != nil:
            Image(systemName: name).resizable().aspectRatio(contentMode: .fit).foregroundStyle(.secondary).padding(3)
        case .file(let path):
            if let image = NSImage(contentsOfFile: path) { Image(nsImage: image).resizable().aspectRatio(contentMode: .fit) }
        default:
            if let art = notice.artwork { Image(nsImage: art).resizable().aspectRatio(contentMode: .fit) }
            else { Image(systemName: notice.defaultSymbol).resizable().aspectRatio(contentMode: .fit) }
        }
    }
}
