import SwiftUI
import PortSentryCore

/// Table of recent events.
struct EventTable: View {
    @Environment(AppModel.self) private var model

    /// Which columns are shown and in what order. Kept in this view (not the model) so
    /// dragging a column does not re-render the whole window, and saved on every change.
    @State private var columnCustomization = EventTable.loadColumnCustomization()

    private static let storageKey = "PortSentry.eventTableColumnCustomization"

    private static func loadColumnCustomization() -> TableColumnCustomization<IncomingEvent> {
        guard let data = UserDefaults.standard.data(forKey: storageKey),
              let saved = try? JSONDecoder().decode(TableColumnCustomization<IncomingEvent>.self, from: data)
        else { return TableColumnCustomization<IncomingEvent>() }
        return saved
    }

    /// Columns the user can show, hide and reorder (header right-click or the Columns menu).
    private static let columns: [(id: String, title: String)] = [
        ("time", "Time"), ("source", "Source"), ("dstIP", "Destination IP"),
        ("dstPort", "Dst port"), ("proto", "Proto"), ("interface", "Interface"),
        ("flags", "Flags"), ("type", "ICMP type"), ("service", "Service"), ("host", "Host"),
        ("process", "Process"), ("state", "State")
    ]

    private func visible(_ id: String) -> Binding<Bool> {
        Binding(
            get: { columnCustomization[visibility: id] != .hidden },
            set: { columnCustomization[visibility: id] = $0 ? .automatic : .hidden }
        )
    }

    var body: some View {
        Table(model.filteredEvents, columnCustomization: $columnCustomization) {
            TableColumn("Time") { (event: IncomingEvent) in
                Text(event.timestamp, format: .dateTime.hour().minute().second())
                    .monospacedDigit()
                    .foregroundStyle(color(for: event.severity))
            }
            .width(90)
            .customizationID("time")

            TableColumn("Source") { (event: IncomingEvent) in
                // Address and ephemeral source port together (IPv6 in brackets).
                let host = event.srcIP.contains(":") ? "[\(event.srcIP)]" : event.srcIP
                Text(verbatim: event.proto == .icmp ? host : "\(host):\(event.srcPort)").monospaced()
            }
            .width(min: 150, ideal: 200)
            .customizationID("source")

            TableColumn("Destination IP") { (event: IncomingEvent) in
                Text(event.dstIP).monospaced()
            }
            .width(min: 120, ideal: 150)
            .customizationID("dstIP")

            TableColumn("Dst port") { (event: IncomingEvent) in
                Text(verbatim: event.proto == .icmp ? "—" : String(event.dstPort)).monospacedDigit()
            }
            .width(80)
            .customizationID("dstPort")

            TableColumn("Proto") { (event: IncomingEvent) in
                Text(event.proto.rawValue)
            }
            .width(60)
            .customizationID("proto")

            TableColumn("Interface") { (event: IncomingEvent) in
                if let name = event.interface {
                    Text(InterfaceNames.label(for: name)).lineLimit(1)
                } else {
                    Text("—").foregroundStyle(.secondary)
                }
            }
            .width(min: 90, ideal: 120)
            .customizationID("interface")

            Group {
                TableColumn("Flags") { (event: IncomingEvent) in
                    Text(event.tcpFlags ?? "—")
                        .monospaced()
                        .foregroundStyle(event.tcpFlags == nil ? .secondary : .primary)
                        .help(event.detail ?? "TCP flags set on the captured packet")
                }
                .width(min: 70, ideal: 90)
                .customizationID("flags")

                TableColumn("ICMP type") { (event: IncomingEvent) in
                    if event.proto == .icmp, let detail = event.detail {
                        // "8 · ICMP echo request (ping)": number first, then the name.
                        Text(ICMPKind.typeNumber(of: detail).map { "\($0) · \(detail)" } ?? detail).lineLimit(1)
                    } else {
                        Text("—").foregroundStyle(.secondary)
                    }
                }
                .width(min: 130, ideal: 190)
                .customizationID("type")

                TableColumn("Service") { (event: IncomingEvent) in
                    Text(event.service ?? "—").foregroundStyle(.secondary)
                }
                .width(min: 80, ideal: 100)
                .customizationID("service")

                TableColumn("Host") { (event: IncomingEvent) in
                    Text(event.hostname ?? "—").foregroundStyle(.secondary).lineLimit(1)
                }
                .width(min: 120, ideal: 180)
                .customizationID("host")

                TableColumn("Process") { (event: IncomingEvent) in
                    if let name = event.processName {
                        Text(event.pid.map { "\(name) (\($0))" } ?? name).lineLimit(1)
                    } else {
                        Text("—").foregroundStyle(.secondary)
                    }
                }
                .width(min: 100, ideal: 150)
                .customizationID("process")

                TableColumn("State") { (event: IncomingEvent) in
                    HStack(spacing: 6) {
                        Circle().fill(color(for: event.severity)).frame(width: 8, height: 8)
                        Text(event.action.rawValue)
                    }
                }
                .width(110)
                .customizationID("state")
            }
        }
        .onChange(of: columnCustomization) {
            if let data = try? JSONEncoder().encode(columnCustomization) {
                UserDefaults.standard.set(data, forKey: Self.storageKey)
            }
        }
        .toolbar {
            ToolbarItem {
                Menu {
                    ForEach(Self.columns, id: \.id) { column in
                        Toggle(column.title, isOn: visible(column.id))
                    }
                    Divider()
                    Button("Reset Columns") {
                        columnCustomization = TableColumnCustomization<IncomingEvent>()
                    }
                } label: {
                    Label("Columns", systemImage: "tablecells")
                }
                .help("Show, hide or reset columns. Drag headers to reorder.")
            }
        }
        .overlay {
            if model.filteredEvents.isEmpty {
                ContentUnavailableView(
                    model.isRunning ? "No events yet" : "Monitor stopped",
                    systemImage: model.isRunning ? "antenna.radiowaves.left.and.right" : "pause.circle",
                    description: Text(model.isRunning
                        ? "Connection attempts will appear here."
                        : "Press Start to begin monitoring.")
                )
            }
        }
    }

    private func color(for severity: Severity) -> Color {
        switch severity {
        case .info: return .secondary
        case .warning: return .orange
        case .critical: return .red
        }
    }
}
