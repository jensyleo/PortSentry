import AppKit
import SignalCore
import PortSentryCore

/// The three protocols Port Sentry watches. Each is a "module" in Settings ▸ Notifications:
/// it can be switched off as a whole, and its notices have their own icons.
enum NoticeModule: String, CaseIterable, Identifiable {
    case tcp = "TCP", udp = "UDP", icmp = "ICMP"

    var id: String { rawValue }
    var category: NotificationCategory { NotificationCategory(rawValue) }
    var proto: NetworkProtocol {
        switch self { case .tcp: return .tcp; case .udp: return .udp; case .icmp: return .icmp }
    }
    var symbol: String {
        switch self { case .tcp: return "arrow.left.arrow.right"; case .udp: return "paperplane"; case .icmp: return "dot.radiowaves.left.and.right" }
    }
    var events: [NoticeEvent] { NoticeEvent.allCases.filter { $0.module == self } }
    var summary: String {
        switch self {
        case .tcp: return "Connection attempts (SYN) and scan probes."
        case .udp: return "Datagrams sent to this Mac."
        case .icmp: return "Pings and the other ICMP messages sent to this Mac."
        }
    }
}

/// Every notification Port Sentry can raise: one per protocol and outcome.
enum NoticeEvent: String, CaseIterable, Identifiable {
    case tcpAccepted = "TCPAccepted", tcpRejected = "TCPRejected", tcpNoResponse = "TCPNoResponse"
    case tcpScanProbe = "TCPScanProbe"
    case udpAccepted = "UDPAccepted", udpRejected = "UDPRejected", udpNoResponse = "UDPNoResponse"
    case icmpAccepted = "ICMPAccepted", icmpNoResponse = "ICMPNoResponse", icmpInformational = "ICMPInformational"

    var id: String { rawValue }

    var module: NoticeModule {
        switch self {
        case .tcpAccepted, .tcpRejected, .tcpNoResponse, .tcpScanProbe: return .tcp
        case .udpAccepted, .udpRejected, .udpNoResponse: return .udp
        case .icmpAccepted, .icmpNoResponse, .icmpInformational: return .icmp
        }
    }

    var title: String {
        switch self {
        case .tcpAccepted, .udpAccepted: return "Connection Accepted"
        case .tcpRejected, .udpRejected: return "Connection Rejected"
        case .tcpNoResponse, .udpNoResponse: return "No Response"
        case .tcpScanProbe: return "Scan Probe"
        case .icmpAccepted: return "Ping Answered"
        case .icmpNoResponse: return "Ping Unanswered"
        case .icmpInformational: return "ICMP Message"
        }
    }

    var summary: String {
        switch self {
        case .tcpAccepted: return "Something is listening on the port and this Mac answered the SYN."
        case .tcpRejected: return "The port is closed: this Mac answered with a reset."
        case .tcpNoResponse: return "Nothing came back (stealth mode or a firewall dropped it)."
        case .tcpScanProbe: return "A packet with flags no real connection uses — typical of port scanners."
        case .udpAccepted: return "A reply was sent, or a process is bound to the port."
        case .udpRejected: return "This Mac answered with ICMP port unreachable."
        case .udpNoResponse: return "No reply and no listener."
        case .icmpAccepted: return "This Mac answered the request (an echo reply to a ping)."
        case .icmpNoResponse: return "A request this Mac did not answer."
        case .icmpInformational: return "Errors, redirects and discovery chatter: nothing was asked of this Mac."
        }
    }

    /// Whether the notice shows the green (accepted) or the red artwork.
    var accepted: Bool { self == .tcpAccepted || self == .udpAccepted || self == .icmpAccepted }
    var informational: Bool { self == .icmpInformational }
    var kind: NotificationKind { self == .tcpScanProbe ? .scanProbe : .connection }

    /// The picture a notice has until somebody picks another.
    var artwork: NSImage? {
        NotificationKind.artwork(accepted: accepted, proto: module.proto, informational: informational)
    }

    /// The event a live capture event belongs to.
    @MainActor
    static func of(_ event: IncomingEvent) -> NoticeEvent {
        let proto = event.proto
        if proto == .tcp, NotificationKind.of(event) == .scanProbe { return .tcpScanProbe }
        if AppModel.noticeInformational(event) { return .icmpInformational }
        let accepted = AppModel.noticeAccepted(event) ?? false
        let silent = event.action == .unanswered
        switch proto {
        case .tcp: return accepted ? .tcpAccepted : (silent ? .tcpNoResponse : .tcpRejected)
        case .udp: return accepted ? .udpAccepted : (silent ? .udpNoResponse : .udpRejected)
        case .icmp: return accepted ? .icmpAccepted : .icmpNoResponse
        }
    }

    /// A made-up event of this kind, for the simulator and the Preview tab.
    var sample: IncomingEvent {
        let proto = module.proto
        let action: EventAction = {
            switch self {
            case .tcpAccepted, .udpAccepted, .icmpAccepted: return .accepted
            case .tcpRejected, .udpRejected: return .rejected
            case .tcpNoResponse, .udpNoResponse, .icmpNoResponse: return .unanswered
            case .tcpScanProbe, .icmpInformational: return .attempt
            }
        }()
        let port = proto == .udp ? 53 : 22
        return IncomingEvent(
            srcIP: "203.0.113.45", srcPort: 51724, dstIP: "192.168.1.20", dstPort: proto == .icmp ? 0 : port,
            proto: proto, action: action,
            severity: self == .tcpScanProbe ? .warning : .info, source: .packetCapture,
            detail: detail, service: proto == .icmp ? nil : (proto == .udp ? "DNS" : "SSH"),
            hostname: "scanner.example.net",
            processName: accepted && proto != .icmp ? (proto == .udp ? "mDNSResponder" : "sshd") : nil,
            pid: accepted && proto != .icmp ? 412 : nil, user: accepted && proto != .icmp ? "root" : nil,
            ipCategory: "Public", tcpFlags: proto == .tcp ? (self == .tcpScanProbe ? "NONE" : "SYN") : nil
        )
    }

    private var detail: String? {
        switch self {
        case .tcpScanProbe: return "Scan probe: NULL scan (no flags)"
        case .icmpAccepted, .icmpNoResponse: return ICMPKind.detail(type: 8, v6: false)
        case .icmpInformational: return ICMPKind.detail(type: 3, v6: false)
        default: return nil
        }
    }
}
