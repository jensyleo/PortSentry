import SwiftUI
import PortSentryCore

/// Table of recent events.
struct EventTable: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Table(model.filteredEvents) {
            TableColumn("Time") { event in
                Text(event.timestamp, format: .dateTime.hour().minute().second())
                    .monospacedDigit()
                    .foregroundStyle(color(for: event.severity))
            }
            .width(90)

            TableColumn("Source IP") { event in
                Text(event.srcIP).monospaced()
            }
            .width(min: 120, ideal: 150)

            TableColumn("Src port") { event in
                Text(verbatim: String(event.srcPort)).monospacedDigit()
            }
            .width(80)

            TableColumn("Destination IP") { event in
                Text(event.dstIP).monospaced()
            }
            .width(min: 120, ideal: 150)

            TableColumn("Dst port") { event in
                Text(verbatim: String(event.dstPort)).monospacedDigit()
            }
            .width(80)

            TableColumn("Proto") { event in
                Text(event.proto.rawValue)
            }
            .width(60)

            TableColumn("Service") { event in
                Text(event.service ?? "—").foregroundStyle(.secondary)
            }
            .width(min: 80, ideal: 100)

            TableColumn("Host") { event in
                Text(event.hostname ?? "—").foregroundStyle(.secondary).lineLimit(1)
            }
            .width(min: 120, ideal: 180)

            TableColumn("Process") { event in
                if let name = event.processName {
                    Text(event.pid.map { "\(name) (\($0))" } ?? name).lineLimit(1)
                } else {
                    Text("—").foregroundStyle(.secondary)
                }
            }
            .width(min: 100, ideal: 150)

            TableColumn("State") { event in
                HStack(spacing: 6) {
                    Circle().fill(color(for: event.severity)).frame(width: 8, height: 8)
                    Text(event.action.rawValue)
                }
            }
            .width(110)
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
