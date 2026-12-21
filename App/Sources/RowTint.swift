import SwiftUI
import PortSentryCore

/// Colour rules for the event table. A row's text is tinted by its protocol, the same
/// hues as the notice icons (TCP blue, UDP teal, ICMP violet). Severity takes
/// precedence, so a scan probe (warning) or an alert (critical) stands out from
/// ordinary traffic whatever its protocol.
enum RowTint: CaseIterable {
    case tcp, udp, icmp, warning, critical

    var label: String {
        switch self {
        case .tcp:      return "TCP"
        case .udp:      return "UDP"
        case .icmp:     return "ICMP"
        case .warning:  return "Warning (e.g. scan probe)"
        case .critical: return "Critical (alert)"
        }
    }

    var color: Color {
        switch self {
        case .tcp:      return .blue
        case .udp:      return .teal
        case .icmp:     return .purple
        case .warning:  return .orange
        case .critical: return .red
        }
    }

    static func of(_ event: IncomingEvent) -> RowTint {
        switch event.severity {
        case .critical: return .critical
        case .warning:  return .warning
        case .info:
            switch event.proto {
            case .tcp:  return .tcp
            case .udp:  return .udp
            case .icmp: return .icmp
            }
        }
    }
}

/// The colour of the dot in the State column: how this Mac answered.
enum StateColor {
    static func of(_ action: EventAction) -> Color {
        switch action {
        case .accepted, .connected: return .green
        case .rejected, .refused:   return .red
        case .unanswered:           return .gray
        case .blocked, .portScan, .flood: return .orange
        case .attempt:              return .secondary
        }
    }

    static let legend: [(Color, String)] = [
        (.green, "Accepted — this Mac answered"),
        (.red, "Rejected — closed port (RST / port unreachable)"),
        (.gray, "No response — dropped or stealth mode"),
        (.secondary, "Attempt — informational, nothing to answer"),
    ]
}

/// The "Color legend" popover.
struct RowTintLegend: View {
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Color legend").font(.headline)
            ForEach(RowTint.allCases, id: \.self) { tint in
                HStack(spacing: 8) {
                    RoundedRectangle(cornerRadius: 3).fill(tint.color).frame(width: 12, height: 12)
                    Text(tint.label)
                }
                .font(.callout)
            }
            Divider()
            Text("State dot").font(.subheadline.bold())
            ForEach(StateColor.legend, id: \.1) { color, label in
                HStack(spacing: 8) {
                    Circle().fill(color).frame(width: 10, height: 10)
                    Text(label)
                }
                .font(.callout)
            }
            Text("A warning or critical row keeps its own color, whatever the protocol.")
                .font(.caption).foregroundStyle(.secondary)
                .frame(maxWidth: 220, alignment: .leading)
        }
        .padding(14)
    }
}
