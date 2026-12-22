import AppKit
import SignalCore
import PortSentryCore

/// The three protocols Port Sentry watches. Each is a "module" in Settings ▸ Notifications:
/// it can be switched off as a whole, and its notices have their own icons.
enum NoticeModule: String, CaseIterable, Identifiable {
    case tcp = "TCP", udp = "UDP", icmp = "ICMP", detections = "Detections"

    var id: String { rawValue }
    var category: NotificationCategory { NotificationCategory(rawValue) }
    var proto: NetworkProtocol {
        switch self { case .tcp, .detections: return .tcp; case .udp: return .udp; case .icmp: return .icmp }
    }
    var symbol: String {
        switch self { case .tcp: return "arrow.left.arrow.right"; case .udp: return "paperplane"; case .icmp: return "dot.radiowaves.left.and.right"; case .detections: return "exclamationmark.shield" }
    }
    var events: [NoticeEvent] { NoticeEvent.allCases.filter { $0.module == self } }
    var summary: String {
        switch self {
        case .tcp: return "Connection attempts (SYN) and scan probes."
        case .udp: return "Datagrams sent to this Mac."
        case .icmp: return "Pings and the other ICMP messages sent to this Mac."
        case .detections: return "Patterns found across many packets: a port scan, a flood, or traffic the macOS firewall blocked."
        }
    }
}

/// Every notification Port Sentry can raise: one per protocol and outcome.
enum NoticeEvent: String, CaseIterable, Identifiable {
    case tcpAccepted = "TCPAccepted", tcpRejected = "TCPRejected", tcpNoResponse = "TCPNoResponse"
    case tcpScanProbe = "TCPScanProbe"
    case udpAccepted = "UDPAccepted", udpRejected = "UDPRejected", udpNoResponse = "UDPNoResponse"
    case icmpAccepted = "ICMPAccepted", icmpNoResponse = "ICMPNoResponse", icmpInformational = "ICMPInformational"
    case detectionPortScan = "DetectionPortScan", detectionFlood = "DetectionFlood", detectionBlocked = "DetectionBlocked"

    var id: String { rawValue }

    var module: NoticeModule {
        switch self {
        case .tcpAccepted, .tcpRejected, .tcpNoResponse, .tcpScanProbe: return .tcp
        case .udpAccepted, .udpRejected, .udpNoResponse: return .udp
        case .icmpAccepted, .icmpNoResponse, .icmpInformational: return .icmp
        case .detectionPortScan, .detectionFlood, .detectionBlocked: return .detections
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
        case .detectionPortScan: return "Port Scan"
        case .detectionFlood: return "Connection Flood"
        case .detectionBlocked: return "Blocked by the Firewall"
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
        case .detectionPortScan: return "One address touched many different ports in a short time (Settings ▸ Alerts sets how many and how fast)."
        case .detectionFlood: return "Too many attempts per second, from anywhere."
        case .detectionBlocked: return "The macOS application firewall dropped the connection before any app saw it."
        }
    }

    /// Whether the notice shows the green (accepted) or the red artwork.
    var accepted: Bool { self == .tcpAccepted || self == .udpAccepted || self == .icmpAccepted }
    var informational: Bool { self == .icmpInformational }
    /// How the banner is marked, which picks its outline colour (Settings ▸ Appearance ▸
    /// Banner styles): accepted green, rejected red, warnings orange, the rest gray.
    var emphasis: IconBadge? {
        switch self {
        case .tcpAccepted, .udpAccepted, .icmpAccepted: return .positive
        case .tcpRejected, .udpRejected, .detectionBlocked: return .negative
        case .tcpScanProbe, .detectionPortScan, .detectionFlood: return .warning
        case .tcpNoResponse, .udpNoResponse, .icmpNoResponse, .icmpInformational: return nil
        }
    }

    var kind: NotificationKind { self == .tcpScanProbe ? .scanProbe : .connection }

    /// The symbol used where there is no artwork, or the artwork is replaced.
    var defaultSymbol: String {
        switch self {
        case .detectionPortScan: return "scope"
        case .detectionFlood: return "water.waves"
        case .detectionBlocked: return "xmark.shield"
        default: return kind.defaultSymbol
        }
    }

    /// The picture a notice has until somebody picks another.
    var artwork: NSImage? {
        NSImage(named: "Notice" + rawValue)
    }

    var artworkData: Data? {
        guard let tiff = artwork?.tiffRepresentation else { return nil }
        return NSBitmapImageRep(data: tiff)?.representation(using: .png, properties: [:])
    }

    /// The event a live capture event belongs to.
    @MainActor
    static func of(_ event: IncomingEvent) -> NoticeEvent {
        let proto = event.proto
        switch event.action {
        case .portScan: return .detectionPortScan
        case .flood: return .detectionFlood
        case .blocked: return .detectionBlocked
        default: break
        }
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
            case .detectionPortScan: return .portScan
            case .detectionFlood: return .flood
            case .detectionBlocked: return .blocked
            }
        }()
        let port = proto == .udp ? 53 : 22
        return IncomingEvent(
            srcIP: "203.0.113.45", srcPort: 51724, dstIP: "192.168.1.20", dstPort: proto == .icmp ? 0 : port,
            proto: proto, action: action,
            severity: (self == .tcpScanProbe || module == .detections) ? .warning : .info, source: .packetCapture,
            detail: detail, service: proto == .icmp ? nil : (proto == .udp ? "DNS" : "SSH"),
            hostname: "scanner.example.net",
            processName: accepted && proto != .icmp ? (proto == .udp ? "mDNSResponder" : "sshd") : nil,
            pid: accepted && proto != .icmp ? 412 : nil, user: accepted && proto != .icmp ? "root" : nil,
            ipCategory: "Public", tcpFlags: proto == .tcp ? (self == .tcpScanProbe ? "NONE" : "SYN") : nil,
            interface: "en0"
        )
    }

    private var detail: String? {
        switch self {
        case .tcpScanProbe: return "Scan probe: NULL scan (no flags)"
        case .icmpAccepted, .icmpNoResponse: return ICMPKind.detail(type: 8, v6: false)
        case .icmpInformational: return ICMPKind.detail(type: 3, v6: false)
        case .detectionPortScan: return "11 ports in 4 s"
        case .detectionFlood: return "120 attempts in 1 s"
        case .detectionBlocked: return "Blocked by the application firewall"
        default: return nil
        }
    }
}

/// A preset of which notifications arrive, as in the picker above the module list.
enum NoticeProfile: String, CaseIterable, Identifiable {
    case minimal, recommended, all, custom

    var id: String { rawValue }

    var label: String {
        switch self {
        case .minimal: return "Minimal"
        case .recommended: return "Recommended"
        case .all: return "All"
        case .custom: return "Custom"
        }
    }

    var explanation: String {
        switch self {
        case .minimal: return "Only what needs attention: accepted TCP connections, scan probes and the detections (port scan, flood, firewall block)."
        case .recommended: return "Everything except the two noisiest: UDP with no response and informational ICMP messages."
        case .all: return "Every notification of every module."
        case .custom: return "Your own selection, made in the modules below."
        }
    }

    /// The notifications a preset switches on; nil for Custom.
    var events: Set<NoticeEvent>? {
        switch self {
        case .minimal: return [.tcpAccepted, .tcpScanProbe, .detectionPortScan, .detectionFlood, .detectionBlocked]
        case .recommended: return Set(NoticeEvent.allCases).subtracting([.udpNoResponse, .icmpInformational])
        case .all: return Set(NoticeEvent.allCases)
        case .custom: return nil
        }
    }
}
