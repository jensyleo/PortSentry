import SwiftUI
import AppKit
import PortSentryCore

/// The right-hand sidebar: everything known about the selected row.
struct EventInspector: View {
    let event: IncomingEvent?

    var body: some View {
        Group {
            if let event {
                content(event)
            } else {
                ContentUnavailableView("No selection",
                                       systemImage: "sidebar.right",
                                       description: Text("Select a row to see its details."))
            }
        }
        .frame(minWidth: 280)
    }

    private func content(_ e: IncomingEvent) -> some View {
        let tint = RowTint.of(e).color
        return ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                header(e, tint: tint)

                section("Connection") {
                    row("Protocol", e.proto.rawValue, tint: tint)
                    stateRow(e)
                    row("Time", e.timestamp.formatted(date: .abbreviated, time: .standard))
                    if let interface = e.interface { row("Interface", InterfaceNames.label(for: interface)) }
                    row("Direction", e.direction.rawValue)
                    row("Severity", e.severity.label, tint: e.severity == .info ? nil : tint)
                }

                section("Source (remote)") {
                    row("Address", e.srcIP, mono: true)
                    if e.proto != .icmp { row("Port", String(e.srcPort), mono: true) }
                    if let host = e.hostname { row("Host", host, mono: true) }
                    if let category = e.ipCategory { row("Category", category) }
                }

                section("Destination (this Mac)") {
                    row("Address", e.dstIP, mono: true)
                    if e.proto != .icmp { row("Port", String(e.dstPort), mono: true) }
                    if let service = e.service { row("Service", service) }
                }

                if e.processName != nil || e.pid != nil || e.user != nil {
                    section("Local process") {
                        if let name = e.processName { row("Process", name) }
                        if let pid = e.pid { row("PID", String(pid), mono: true) }
                        if let user = e.user { row("User", user) }
                    }
                }

                if e.proto == .tcp, let flags = e.tcpFlags {
                    section("TCP") {
                        row("Flags", flags, mono: true)
                    }
                }

                if e.proto == .icmp {
                    section("ICMP") {
                        if let number = ICMPKind.typeNumber(of: e.detail) { row("Type", String(number), mono: true) }
                        row("Kind", ICMPKind.of(detail: e.detail).title)
                    }
                }

                if let detail = e.detail {
                    section("Detail") { Text(detail).font(.callout).textSelection(.enabled) }
                }

                Button {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(summary(e), forType: .string)
                } label: {
                    Label("Copy details", systemImage: "doc.on.doc")
                }
            }
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func header(_ e: IncomingEvent, tint: Color) -> some View {
        HStack(spacing: 10) {
            if let accepted = AppModel.noticeAccepted(e),
               let art = NotificationKind.artwork(accepted: accepted, proto: e.proto,
                                           informational: AppModel.noticeInformational(e)) {
                Image(nsImage: art).resizable().aspectRatio(contentMode: .fit).frame(width: 44, height: 44)
            } else {
                Image(systemName: "shield.lefthalf.filled").font(.largeTitle).foregroundStyle(tint)
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(title(e)).font(.headline).foregroundStyle(tint)
                Text(e.action.rawValue).font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    private func title(_ e: IncomingEvent) -> String {
        switch e.proto {
        case .icmp: return e.detail ?? "ICMP"
        default:
            let port = e.service.map { "\($0) (\(e.dstPort))" } ?? "Port \(e.dstPort)"
            return "Inbound \(e.proto.rawValue) · \(port)"
        }
    }

    private func stateRow(_ e: IncomingEvent) -> some View {
        HStack(alignment: .top) {
            Text("State").foregroundStyle(.secondary).frame(width: 96, alignment: .leading)
            HStack(spacing: 6) {
                Circle().fill(StateColor.of(e.action)).frame(width: 8, height: 8)
                Text(e.action.rawValue).textSelection(.enabled)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .font(.callout)
    }

    private func section<Content: View>(_ title: String, @ViewBuilder _ content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.subheadline).fontWeight(.semibold).foregroundStyle(.secondary)
            content()
        }
    }

    private func row(_ label: String, _ value: String, tint: Color? = nil, mono: Bool = false) -> some View {
        HStack(alignment: .top) {
            Text(label).foregroundStyle(.secondary).frame(width: 96, alignment: .leading)
            Text(value)
                .foregroundStyle(tint ?? .primary)
                .font(mono ? .system(.callout, design: .monospaced) : .callout)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .font(.callout)
    }

    /// Plain-text copy of the selected event.
    private func summary(_ e: IncomingEvent) -> String {
        var lines = [
            title(e),
            "State: \(e.action.rawValue)",
            "Time: \(e.timestamp.formatted(date: .abbreviated, time: .standard))",
            "Source: \(e.proto == .icmp ? e.srcIP : "\(e.srcIP):\(e.srcPort)")",
            "Destination: \(e.proto == .icmp ? e.dstIP : "\(e.dstIP):\(e.dstPort)")"
        ]
        if let interface = e.interface { lines.append("Interface: \(InterfaceNames.label(for: interface))") }
        if let host = e.hostname { lines.append("Host: \(host)") }
        if let name = e.processName { lines.append("Process: \(name)\(e.pid.map { " (\($0))" } ?? "")") }
        if let flags = e.tcpFlags { lines.append("TCP flags: \(flags)") }
        if let detail = e.detail { lines.append(detail) }
        return lines.joined(separator: "\n")
    }
}
