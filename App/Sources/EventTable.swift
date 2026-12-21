import SwiftUI
import PortSentryCore

/// Table of recent events.
struct EventTable: View {
    @Environment(AppModel.self) private var model
    /// The selected row; the inspector sidebar shows its details.
    @Binding var selection: Set<IncomingEvent.ID>
    /// Column sorting; empty keeps the model's own order (newest first).
    @State private var sortOrder: [KeyPathComparator<IncomingEvent>] = []

    /// Which columns are shown and in what order. Kept in this view (not the model) so
    /// dragging a column does not re-render the whole window, and saved on every change.
    @State private var columnCustomization = EventTable.loadColumnCustomization()
    @State private var showLegend = false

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

    /// The filtered events in the chosen column order.
    private var rows: [IncomingEvent] {
        sortOrder.isEmpty ? model.filteredEvents : model.filteredEvents.sorted(using: sortOrder)
    }

    var body: some View {
        Table(rows, selection: $selection, sortOrder: $sortOrder, columnCustomization: $columnCustomization) {
            TableColumn("Time", value: \.timestamp) { (event: IncomingEvent) in
                Text(event.timestamp, format: .dateTime.hour().minute().second())
                    .monospacedDigit()
                    .foregroundStyle(RowTint.of(event).color)
            }
            .width(min: 40, ideal: 90)
            .customizationID("time")

            TableColumn("Source", value: \.sortSource) { (event: IncomingEvent) in
                // Address and ephemeral source port together (IPv6 in brackets).
                let host = event.srcIP.contains(":") ? "[\(event.srcIP)]" : event.srcIP
                Text(verbatim: event.proto == .icmp ? host : "\(host):\(event.srcPort)").monospaced()
                    .foregroundStyle(RowTint.of(event).color)
            }
            .width(min: 40, ideal: 200)
            .customizationID("source")

            TableColumn("Destination IP", value: \.dstIP) { (event: IncomingEvent) in
                Text(event.dstIP).monospaced().foregroundStyle(RowTint.of(event).color)
            }
            .width(min: 40, ideal: 150)
            .customizationID("dstIP")

            TableColumn("Dst port", value: \.dstPort) { (event: IncomingEvent) in
                Text(verbatim: event.proto == .icmp ? "—" : String(event.dstPort)).monospacedDigit()
                    .foregroundStyle(RowTint.of(event).color)
            }
            .width(min: 40, ideal: 80)
            .customizationID("dstPort")

            TableColumn("Proto", value: \.sortProto) { (event: IncomingEvent) in
                Text(event.proto.rawValue).bold().foregroundStyle(RowTint.of(event).color)
            }
            .width(min: 40, ideal: 60)
            .customizationID("proto")

            TableColumn("Interface", value: \.sortInterface) { (event: IncomingEvent) in
                if let name = event.interface {
                    Text(InterfaceNames.label(for: name)).lineLimit(1).foregroundStyle(RowTint.of(event).color)
                } else {
                    Text("—").foregroundStyle(.secondary)
                }
            }
            .width(min: 40, ideal: 120)
            .customizationID("interface")

            Group {
                TableColumn("Flags", value: \.sortFlags) { (event: IncomingEvent) in
                    Text(event.tcpFlags ?? "—")
                        .monospaced()
                        .foregroundStyle(event.tcpFlags == nil ? Color.secondary : RowTint.of(event).color)
                        .help(event.detail ?? "TCP flags set on the captured packet")
                }
                .width(min: 40, ideal: 90)
                .customizationID("flags")

                TableColumn("ICMP type", value: \.sortICMPType) { (event: IncomingEvent) in
                    if event.proto == .icmp, let detail = event.detail {
                        // "8 · ICMP echo request (ping)": number first, then the name.
                        Text(ICMPKind.typeNumber(of: detail).map { "\($0) · \(detail)" } ?? detail).lineLimit(1)
                            .foregroundStyle(RowTint.of(event).color)
                    } else {
                        Text("—").foregroundStyle(.secondary)
                    }
                }
                .width(min: 40, ideal: 190)
                .customizationID("type")

                TableColumn("Service", value: \.sortService) { (event: IncomingEvent) in
                    Text(event.service ?? "—")
                        .foregroundStyle(event.service == nil ? Color.secondary : RowTint.of(event).color)
                }
                .width(min: 40, ideal: 100)
                .customizationID("service")

                TableColumn("Host", value: \.sortHost) { (event: IncomingEvent) in
                    Text(event.hostname ?? "—").lineLimit(1)
                        .foregroundStyle(event.hostname == nil ? Color.secondary : RowTint.of(event).color)
                }
                .width(min: 40, ideal: 180)
                .customizationID("host")

                TableColumn("Process", value: \.sortProcess) { (event: IncomingEvent) in
                    if let name = event.processName {
                        Text(event.pid.map { "\(name) (\($0))" } ?? name).lineLimit(1)
                            .foregroundStyle(RowTint.of(event).color)
                    } else {
                        Text("—").foregroundStyle(.secondary)
                    }
                }
                .width(min: 40, ideal: 150)
                .customizationID("process")

                TableColumn("State", value: \.sortState) { (event: IncomingEvent) in
                    HStack(spacing: 6) {
                        Circle().fill(StateColor.of(event.action)).frame(width: 8, height: 8)
                        Text(event.action.rawValue).foregroundStyle(RowTint.of(event).color)
                    }
                }
                .width(110)
                .customizationID("state")
            }
        }
        .background(ColumnAutofit(cellTexts: { title in model.filteredEvents.map { Self.cellText(title, $0) } },
                                  monospaced: ["Source", "Destination IP", "Flags"], bold: ["Proto"]))
        .contextMenu(forSelectionType: IncomingEvent.ID.self) { ids in
            if !ids.isEmpty {
                let picked = rows.filter { ids.contains($0.id) }
                Button(picked.count == 1 ? "Copy Row" : "Copy \(picked.count) Rows") { copy(picked.map(Self.line)) }
                if let first = picked.first {
                    Button("Copy Source IP") { copy([first.srcIP]) }
                    if first.proto != .icmp { Button("Copy Destination Port") { copy([String(first.dstPort)]) } }
                    Divider()
                    Button("Ignore \(first.srcIP)…") { model.config.ignoredIPs.insert(first.srcIP) }
                }
            }
        }
        .onChange(of: columnCustomization) {
            if let data = try? JSONEncoder().encode(columnCustomization) {
                UserDefaults.standard.set(data, forKey: Self.storageKey)
            }
        }
        .toolbar {
            ToolbarItem {
                Button { showLegend.toggle() } label: { Label("Color legend", systemImage: "paintpalette") }
                    .help("What the row colors mean")
                    .popover(isPresented: $showLegend, arrowEdge: .bottom) { RowTintLegend() }
            }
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

    /// The text each column shows for an event, used to size a column to its content.
    private static func cellText(_ title: String, _ e: IncomingEvent) -> String {
        switch title {
        case "Time": return e.timestamp.formatted(.dateTime.hour().minute().second())
        case "Source":
            let host = e.srcIP.contains(":") ? "[\(e.srcIP)]" : e.srcIP
            return e.proto == .icmp ? host : "\(host):\(e.srcPort)"
        case "Destination IP": return e.dstIP
        case "Dst port": return e.proto == .icmp ? "—" : String(e.dstPort)
        case "Proto": return e.proto.rawValue
        case "Interface": return e.interface.map(InterfaceNames.label(for:)) ?? "—"
        case "Flags": return e.tcpFlags ?? "—"
        case "ICMP type":
            guard e.proto == .icmp, let d = e.detail else { return "—" }
            return ICMPKind.typeNumber(of: d).map { "\($0) · \(d)" } ?? d
        case "Service": return e.service ?? "—"
        case "Host": return e.hostname ?? "—"
        case "Process": return e.processName.map { n in e.pid.map { "\(n) (\($0))" } ?? n } ?? "—"
        case "State": return e.action.rawValue + "    "
        default: return ""
        }
    }

    private func copy(_ lines: [String]) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(lines.joined(separator: "\n"), forType: .string)
    }

    /// One tab-separated line per row, for pasting into a spreadsheet.
    private static func line(_ e: IncomingEvent) -> String {
        [e.timestamp.formatted(date: .numeric, time: .standard),
         e.proto.rawValue,
         e.proto == .icmp ? e.srcIP : "\(e.srcIP):\(e.srcPort)",
         e.proto == .icmp ? e.dstIP : "\(e.dstIP):\(e.dstPort)",
         e.interface ?? "", e.tcpFlags ?? "", e.detail ?? "", e.service ?? "", e.hostname ?? "",
         e.processName ?? "", e.action.rawValue].joined(separator: "\t")
    }
}

/// Sort keys for the table columns (the optional fields compare as empty text).
extension IncomingEvent {
    var sortSource: String { srcIP }
    var sortProto: String { proto.rawValue }
    var sortInterface: String { interface ?? "" }
    var sortFlags: String { tcpFlags ?? "" }
    var sortICMPType: Int { proto == .icmp ? (ICMPKind.typeNumber(of: detail) ?? -1) : -1 }
    var sortService: String { service ?? "" }
    var sortHost: String { hostname ?? "" }
    var sortProcess: String { processName ?? "" }
    var sortState: String { action.rawValue }
}
