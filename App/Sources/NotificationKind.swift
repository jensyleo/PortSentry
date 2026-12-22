import AppKit
import Foundation
import SignalCore
import PortSentryCore

/// The kinds of notice Port Sentry can raise. Each can be switched on or off and
/// given its own icon (Settings ▸ Notifications) and is listed in the Preview tab.
enum NotificationKind: String, CaseIterable, Identifiable {
    /// A normal inbound connection attempt (SYN).
    case connection = "InboundConnection"
    /// A scan probe: a TCP flag combination that never occurs in a real connection.
    case scanProbe = "ScanProbe"

    var id: String { rawValue }

    var title: String {
        switch self {
        case .connection: return "Inbound connection attempt (TCP, UDP or ICMP)"
        case .scanProbe:  return "Scan probe (NULL / FIN / XMAS…)"
        }
    }

    var summary: String {
        switch self {
        case .connection: return "Someone tried to open a TCP connection (SYN), sent a UDP datagram or pinged (ICMP) this Mac."
        case .scanProbe:  return "A packet with flags no real connection uses — typical of port scanners."
        }
    }

    var defaultSymbol: String {
        switch self {
        case .connection: return "shield.lefthalf.filled"
        case .scanProbe:  return "exclamationmark.shield"
        }
    }

    var badge: IconBadge? { self == .scanProbe ? .warning : nil }

    static func of(_ event: IncomingEvent) -> NotificationKind {
        event.detail?.hasPrefix("Scan probe") == true ? .scanProbe : .connection
    }
}
