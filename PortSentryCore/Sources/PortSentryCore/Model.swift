import Foundation

/// Transport protocol of the observed event.
public enum NetworkProtocol: String, Sendable, Codable, CaseIterable {
    case tcp = "TCP"
    case udp = "UDP"
    case icmp = "ICMP"
}

/// Traffic direction. Currently the pipeline only reports inbound.
public enum TrafficDirection: String, Sendable, Codable {
    case inbound = "Inbound"
    case outbound = "Outbound"
}

/// Decision applied to the connection. Blocking requires a firewall backend
/// (Network Extension), a future phase — for now everything is only logged.
public enum Decision: String, Sendable, Codable {
    case logged = "Logged"
    case allowed = "Allowed"
    case blocked = "Blocked"
}

/// State / classification of an inbound event.
public enum EventAction: String, Sendable, Codable, CaseIterable {
    /// Connection attempt (SYN to a honeypot, or first UDP datagram).
    case attempt = "Attempt"
    /// Established connection (completed handshake / active session).
    case connected = "Connected"
    /// Connection refused by the host (RST / closed port).
    case refused = "Refused"
    /// Connection blocked by the macOS firewall.
    case blocked = "Blocked"
    /// Derived alert: port scan.
    case portScan = "Port Scan"
    /// Derived alert: connection flood.
    case flood = "Flood"
    /// This machine answered the SYN with SYN+ACK: the port accepted it.
    case accepted = "Accepted"
    /// This machine answered the SYN with RST: nothing listens there.
    case rejected = "Rejected"
    /// This machine sent no answer at all (firewall drop / stealth mode).
    case unanswered = "No response"
}

/// Severity for presentation and filtering.
public enum Severity: Int, Sendable, Codable, Comparable, CaseIterable {
    case info = 0
    case warning = 1
    case critical = 2

    public static func < (lhs: Severity, rhs: Severity) -> Bool {
        lhs.rawValue < rhs.rawValue
    }

    public var label: String {
        switch self {
        case .info: return "Info"
        case .warning: return "Warning"
        case .critical: return "Critical"
        }
    }
}

/// Source that originated the event (tells how complete the signal is).
public enum EventSource: String, Sendable, Codable {
    /// Honeypot port opened by the app (NWListener).
    case honeypot
    /// Application Firewall event (Unified Logging).
    case firewall
    /// Polling of established connections (lsof/netstat).
    case poller
    /// Alert synthesized by the detection engine.
    case detection
    /// Raw packet capture (Route B).
    case packetCapture
}

/// A normalized inbound event. This is the unit that flows through the whole
/// system: capture → detection → storage → UI.
public struct IncomingEvent: Sendable, Identifiable, Codable, Hashable {
    public let id: UUID
    public let timestamp: Date
    public let srcIP: String
    public let srcPort: Int
    public let dstIP: String
    public let dstPort: Int
    public let proto: NetworkProtocol
    public let action: EventAction
    public let severity: Severity
    public let source: EventSource
    /// Optional human-readable detail (e.g. "11 ports in 4 s").
    public let detail: String?

    // MARK: Enrichment (filled progressively by the daemon and the app)

    public let direction: TrafficDirection
    /// Service name associated with the destination port (e.g. "SSH").
    public let service: String?
    /// Reverse-DNS hostname of the source IP, if any.
    public let hostname: String?
    /// Local process that owns the destination port (e.g. "sshd").
    public let processName: String?
    public let pid: Int?
    /// Owner user of the process.
    public let user: String?
    /// Category of the source IP (LAN, Loopback, Public, …).
    public let ipCategory: String?
    /// Decision applied to the connection.
    public let decision: Decision
    /// TCP flags set on the captured packet, e.g. "SYN" or "FIN+PSH+URG".
    /// `nil` for non-TCP events.
    public let tcpFlags: String?
    /// BSD name of the interface the packet was captured on (e.g. "en0"); `nil` for
    /// events recorded before this field existed or not coming from a capture.
    public let interface: String?

    public init(
        id: UUID = UUID(),
        timestamp: Date = Date(),
        srcIP: String,
        srcPort: Int,
        dstIP: String,
        dstPort: Int,
        proto: NetworkProtocol,
        action: EventAction,
        severity: Severity,
        source: EventSource,
        detail: String? = nil,
        direction: TrafficDirection = .inbound,
        service: String? = nil,
        hostname: String? = nil,
        processName: String? = nil,
        pid: Int? = nil,
        user: String? = nil,
        ipCategory: String? = nil,
        decision: Decision = .logged,
        tcpFlags: String? = nil,
        interface: String? = nil
    ) {
        self.id = id
        self.timestamp = timestamp
        self.srcIP = srcIP
        self.srcPort = srcPort
        self.dstIP = dstIP
        self.dstPort = dstPort
        self.proto = proto
        self.action = action
        self.severity = severity
        self.source = source
        self.detail = detail
        self.direction = direction
        self.service = service
        self.hostname = hostname
        self.processName = processName
        self.pid = pid
        self.user = user
        self.ipCategory = ipCategory
        self.decision = decision
        self.tcpFlags = tcpFlags
        self.interface = interface
    }

    /// Returns a copy whose state (and optionally detail) were settled once the
    /// handshake answer — or the lack of one — is known. Keeps the same id.
    public func resolved(action: EventAction, detail: String? = nil) -> IncomingEvent {
        IncomingEvent(
            id: id, timestamp: timestamp, srcIP: srcIP, srcPort: srcPort,
            dstIP: dstIP, dstPort: dstPort, proto: proto, action: action,
            severity: severity, source: source, detail: detail ?? self.detail,
            direction: direction, service: service, hostname: hostname,
            processName: processName, pid: pid, user: user, ipCategory: ipCategory,
            decision: decision, tcpFlags: tcpFlags, interface: interface
        )
    }

    /// Returns a copy with enrichment fields overridden (keeps the same id).
    public func enriched(
        service: String? = nil,
        hostname: String? = nil,
        processName: String? = nil,
        pid: Int? = nil,
        user: String? = nil,
        ipCategory: String? = nil
    ) -> IncomingEvent {
        IncomingEvent(
            id: id, timestamp: timestamp, srcIP: srcIP, srcPort: srcPort,
            dstIP: dstIP, dstPort: dstPort, proto: proto, action: action,
            severity: severity, source: source, detail: detail, direction: direction,
            service: service ?? self.service,
            hostname: hostname ?? self.hostname,
            processName: processName ?? self.processName,
            pid: pid ?? self.pid,
            user: user ?? self.user,
            ipCategory: ipCategory ?? self.ipCategory,
            decision: decision,
            tcpFlags: tcpFlags,
            interface: interface
        )
    }
}
