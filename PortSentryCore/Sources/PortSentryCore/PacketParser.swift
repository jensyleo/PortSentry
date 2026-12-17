import Foundation
import Darwin

/// Link-layer type of the captured packet.
public enum LinkLayer: Sendable {
    case ethernet   // DLT_EN10MB: 14-byte Ethernet header
    case null       // DLT_NULL: 4 bytes with the address family
    case raw        // DLT_RAW: the packet starts directly at the IP header
}

/// How this machine answered an inbound connection attempt (TCP) or datagram (UDP).
public struct PacketResponse: Sendable, Equatable {
    public enum Kind: Sendable { case accepted, rejected }
    public let proto: NetworkProtocol
    /// The host that sent the SYN / datagram (the destination of our answer).
    public let remoteIP: String
    public let remotePort: Int
    /// The local port that was targeted (the source of our answer).
    public let localPort: Int
    public let kind: Kind

    public init(proto: NetworkProtocol = .tcp, remoteIP: String, remotePort: Int,
                localPort: Int, kind: Kind) {
        self.proto = proto; self.remoteIP = remoteIP; self.remotePort = remotePort
        self.localPort = localPort; self.kind = kind
    }
}

/// A UDP datagram this machine sent: lets inbound datagrams that are replies to
/// our own traffic be told apart from genuine inbound requests.
public struct UDPSent: Sendable, Equatable {
    public let localPort: Int
    public let remoteIP: String
    public let remotePort: Int
}

/// Converts a raw packet (link layer + IP + TCP/UDP) into an `IncomingEvent`.
/// It is **pure and stateless**: it never touches `/dev/bpf`, so it can be
/// tested with hand-crafted bytes.
///
/// Source vs destination are taken **as they appear in the packet**, which for
/// inbound traffic means: `src` = the remote/external host that sent the packet
/// (its port is usually the remote ephemeral port), and `dst` = this machine
/// (its port is the one being targeted here — e.g. 22 for an inbound SSH SYN).
/// The service name is therefore derived from the destination port.
/// Caveat: inbound UDP also includes *replies* to this machine's own outbound
/// traffic (DNS/QUIC responses), where the destination port is a local ephemeral
/// port and the well-known service is on the source port — distinguishing those
/// from genuine inbound requests needs connection-state tracking (future phase).
///
/// It only produces events for:
///  - TCP with SYN set and ACK clear  → inbound connection attempt.
///  - UDP (any datagram)              → inbound attempt/activity.
///  - ICMP (v4/v6)                    → inbound ICMP activity (no ports).
public struct PacketParser: Sendable {

    /// Local IPs of the machine, used to drop traffic originated by ourselves.
    public let localIPs: Set<String>

    /// IP protocol numbers to report: TCP (6) and UDP (17). ICMP (1 / 58) is parked
    /// for a later phase (see PENDING); its parsing is kept and unit-tested and is
    /// enabled by passing `allProtocols`.
    public let reportedProtocols: Set<UInt8>
    /// Diagnostic only: report every inbound TCP packet (any flags) instead of
    /// just connection attempts and probes. Used by `pscapture --all`.
    public let reportAllTCP: Bool

    /// TCP + UDP + ICMPv4 + ICMPv6 (for tests / future phases).
    public static let allProtocols: Set<UInt8> = [6, 17, 1, 58]

    /// Directed-broadcast addresses of the local subnets (e.g. `10.4.200.255`).
    public let broadcastIPs: Set<String>

    public init(localIPs: Set<String> = [], broadcastIPs: Set<String> = [], reportedProtocols: Set<UInt8> = [6, 17],
                reportAllTCP: Bool = false) {
        self.localIPs = localIPs
        self.broadcastIPs = broadcastIPs
        self.reportedProtocols = reportedProtocols
        self.reportAllTCP = reportAllTCP
    }

    public func parse(_ pkt: UnsafeRawBufferPointer, link: LinkLayer, now: Date = Date()) -> IncomingEvent? {
        guard let (ipOffset, version) = ipStart(pkt, link: link) else { return nil }
        switch version {
        case 4: return parseIPv4(pkt, ipOffset: ipOffset, now: now)
        case 6: return parseIPv6(pkt, ipOffset: ipOffset, now: now)
        default: return nil
        }
    }

    /// Common IP-level view of a packet.
    private struct IPInfo { let src: String, dst: String, proto: UInt8, transport: Int }

    private func ipInfo(_ pkt: UnsafeRawBufferPointer, link: LinkLayer) -> IPInfo? {
        guard let (ipOffset, version) = ipStart(pkt, link: link) else { return nil }
        switch version {
        case 4:
            guard pkt.count >= ipOffset + 20 else { return nil }
            let ihl = Int(pkt[ipOffset] & 0x0F) * 4
            guard ihl >= 20, pkt.count >= ipOffset + ihl else { return nil }
            return IPInfo(src: ipv4String(pkt, ipOffset + 12), dst: ipv4String(pkt, ipOffset + 16),
                          proto: pkt[ipOffset + 9], transport: ipOffset + ihl)
        case 6:
            guard pkt.count >= ipOffset + 40 else { return nil }
            return IPInfo(src: ipv6String(pkt, ipOffset + 8), dst: ipv6String(pkt, ipOffset + 24),
                          proto: pkt[ipOffset + 6], transport: ipOffset + 40)
        default: return nil
        }
    }

    /// Parses a packet **sent by this machine** and, if it answers something
    /// inbound, says how: TCP SYN+ACK (accepted) / RST (rejected), or an ICMP
    /// "port unreachable" for a UDP datagram (rejected). Everything else
    /// (including packets from other hosts) returns `nil`.
    public func parseResponse(_ pkt: UnsafeRawBufferPointer, link: LinkLayer) -> PacketResponse? {
        guard let ip = ipInfo(pkt, link: link),
              localIPs.contains(ip.src), !isLocalOrLoopback(ip.dst) else { return nil }
        let t = ip.transport
        switch ip.proto {
        case 6:
            guard pkt.count >= t + 14 else { return nil }
            let flags = pkt[t + 13]
            let kind: PacketResponse.Kind
            if flags & Self.rst != 0 {
                kind = .rejected
            } else if flags & Self.syn != 0, flags & Self.ack != 0 {
                kind = .accepted
            } else {
                return nil
            }
            return PacketResponse(proto: .tcp, remoteIP: ip.dst, remotePort: Int(be16(pkt, t + 2)),
                                  localPort: Int(be16(pkt, t)), kind: kind)
        case 1:   // ICMPv4 destination unreachable / port unreachable
            guard pkt.count >= t + 8 + 20 + 4, pkt[t] == 3, pkt[t + 1] == 3 else { return nil }
            let inner = t + 8
            let ihl = Int(pkt[inner] & 0x0F) * 4
            guard pkt[inner] >> 4 == 4, ihl >= 20, pkt[inner + 9] == 17,
                  pkt.count >= inner + ihl + 4 else { return nil }
            return PacketResponse(proto: .udp, remoteIP: ipv4String(pkt, inner + 12),
                                  remotePort: Int(be16(pkt, inner + ihl)),
                                  localPort: Int(be16(pkt, inner + ihl + 2)), kind: .rejected)
        case 58:  // ICMPv6 destination unreachable, code 4 = port unreachable
            guard pkt.count >= t + 8 + 40 + 4, pkt[t] == 1, pkt[t + 1] == 4 else { return nil }
            let inner = t + 8
            guard pkt[inner] >> 4 == 6, pkt[inner + 6] == 17 else { return nil }
            return PacketResponse(proto: .udp, remoteIP: ipv6String(pkt, inner + 8),
                                  remotePort: Int(be16(pkt, inner + 40)),
                                  localPort: Int(be16(pkt, inner + 42)), kind: .rejected)
        default:
            return nil
        }
    }

    /// Parses a UDP datagram **sent by this machine** to a remote host.
    public func parseUDPSent(_ pkt: UnsafeRawBufferPointer, link: LinkLayer) -> UDPSent? {
        guard let ip = ipInfo(pkt, link: link), ip.proto == 17,
              localIPs.contains(ip.src), !isLocalOrLoopback(ip.dst),
              pkt.count >= ip.transport + 8 else { return nil }
        return UDPSent(localPort: Int(be16(pkt, ip.transport)), remoteIP: ip.dst,
                       remotePort: Int(be16(pkt, ip.transport + 2)))
    }

    public func parseUDPSent(bytes: [UInt8], link: LinkLayer) -> UDPSent? {
        bytes.withUnsafeBytes { parseUDPSent($0, link: link) }
    }

    /// Convenience for tests: parse a response from a byte array.
    public func parseResponse(bytes: [UInt8], link: LinkLayer) -> PacketResponse? {
        bytes.withUnsafeBytes { parseResponse($0, link: link) }
    }

    /// Convenience for tests: parse from a byte array.
    public func parse(bytes: [UInt8], link: LinkLayer, now: Date = Date()) -> IncomingEvent? {
        bytes.withUnsafeBytes { parse($0, link: link, now: now) }
    }

    // MARK: - Link layer

    private func ipStart(_ pkt: UnsafeRawBufferPointer, link: LinkLayer) -> (offset: Int, version: Int)? {
        switch link {
        case .ethernet:
            guard pkt.count >= 14 else { return nil }
            let etherType = be16(pkt, 12)
            switch etherType {
            case 0x0800: return (14, 4)
            case 0x86DD: return (14, 6)
            default: return nil
            }
        case .null:
            guard pkt.count >= 4 else { return nil }
            // Address family in host byte order (4 bytes).
            let family = UInt32(pkt[0]) | UInt32(pkt[1]) << 8 | UInt32(pkt[2]) << 16 | UInt32(pkt[3]) << 24
            if family == UInt32(AF_INET) { return (4, 4) }
            if family == UInt32(AF_INET6) { return (4, 6) }
            return nil
        case .raw:
            guard pkt.count >= 1 else { return nil }
            let version = Int(pkt[0] >> 4)
            return version == 4 || version == 6 ? (0, version) : nil
        }
    }

    // MARK: - IPv4 / IPv6

    private func parseIPv4(_ pkt: UnsafeRawBufferPointer, ipOffset: Int, now: Date) -> IncomingEvent? {
        guard pkt.count >= ipOffset + 20 else { return nil }
        let ihl = Int(pkt[ipOffset] & 0x0F) * 4
        guard ihl >= 20, pkt.count >= ipOffset + ihl else { return nil }
        let proto = pkt[ipOffset + 9]
        let src = ipv4String(pkt, ipOffset + 12)
        let dst = ipv4String(pkt, ipOffset + 16)
        return makeEvent(pkt, transportOffset: ipOffset + ihl, proto: proto,
                         srcIP: src, dstIP: dst, now: now)
    }

    private func parseIPv6(_ pkt: UnsafeRawBufferPointer, ipOffset: Int, now: Date) -> IncomingEvent? {
        guard pkt.count >= ipOffset + 40 else { return nil }
        // Extension headers are not walked (MVP): the direct Next Header is used.
        let proto = pkt[ipOffset + 6]
        let src = ipv6String(pkt, ipOffset + 8)
        let dst = ipv6String(pkt, ipOffset + 24)
        return makeEvent(pkt, transportOffset: ipOffset + 40, proto: proto,
                         srcIP: src, dstIP: dst, now: now)
    }

    // MARK: - TCP / UDP / ICMP

    private func makeEvent(_ pkt: UnsafeRawBufferPointer, transportOffset: Int, proto: UInt8,
                           srcIP: String, dstIP: String, now: Date) -> IncomingEvent? {
        // Drop traffic originated by the machine itself or loopback.
        guard !isLocalOrLoopback(srcIP) else { return nil }
        // Phase 1: only the configured protocols (TCP by default) are reported.
        guard reportedProtocols.contains(proto) else { return nil }

        switch proto {
        case 6: // TCP
            guard pkt.count >= transportOffset + 14 else { return nil }
            let flags = pkt[transportOffset + 13]
            let srcPort = Int(be16(pkt, transportOffset))
            let dstPort = Int(be16(pkt, transportOffset + 2))
            let names = Self.flagNames(flags)

            if reportAllTCP {
                // Diagnostic mode: every inbound TCP packet, flags shown as-is.
                return event(srcIP, srcPort, dstIP, dstPort, .tcp, now, tcpFlags: names,
                             detail: Self.probeKind(flags).map { "Scan probe: \($0)" })
            }
            // A scan probe: flag combinations that never occur in a real
            // connection (NULL, XMAS, FIN without ACK, SYN+FIN, SYN+RST).
            if let probe = Self.probeKind(flags) {
                return event(srcIP, srcPort, dstIP, dstPort, .tcp, now,
                             severity: .warning, tcpFlags: names,
                             detail: "Scan probe: \(probe)")
            }
            // A normal inbound connection attempt: SYN without ACK.
            guard (flags & Self.syn) != 0, (flags & Self.ack) == 0 else { return nil }
            return event(srcIP, srcPort, dstIP, dstPort, .tcp, now, tcpFlags: names)

        case 17: // UDP
            guard pkt.count >= transportOffset + 8 else { return nil }
            let srcPort = Int(be16(pkt, transportOffset))
            let dstPort = Int(be16(pkt, transportOffset + 2))
            // Discovery chatter (mDNS, SSDP, NetBIOS…) goes to multicast/broadcast: not a
            // connection aimed at this Mac.
            guard !Self.isMulticastOrBroadcast(dstIP), !broadcastIPs.contains(dstIP) else { return nil }
            guard Self.isInboundUDPRequest(srcPort: srcPort, dstPort: dstPort) else { return nil }
            return event(srcIP, srcPort, dstIP, dstPort, .udp, now)

        case 1: // ICMPv4
            guard pkt.count >= transportOffset + 4 else { return nil }
            let type = pkt[transportOffset]
            // Drop replies/errors to our own outbound traffic; keep inbound-
            // initiated types (echo request, solicitations, …).
            guard !Self.icmpv4ReplyTypes.contains(type) else { return nil }
            return event(srcIP, 0, dstIP, 0, .icmp, now,
                         detail: Self.icmpv4Detail(type: type))

        case 58: // ICMPv6
            guard pkt.count >= transportOffset + 4 else { return nil }
            let type = pkt[transportOffset]
            guard !Self.icmpv6ReplyTypes.contains(type) else { return nil }
            return event(srcIP, 0, dstIP, 0, .icmp, now,
                         detail: Self.icmpv6Detail(type: type))

        default:
            return nil
        }
    }

    private func event(_ srcIP: String, _ srcPort: Int, _ dstIP: String, _ dstPort: Int,
                       _ proto: NetworkProtocol, _ now: Date,
                       severity: Severity = .info, tcpFlags: String? = nil,
                       detail: String? = nil) -> IncomingEvent {
        IncomingEvent(
            timestamp: now,
            srcIP: srcIP, srcPort: srcPort,
            dstIP: dstIP, dstPort: dstPort,
            proto: proto, action: .attempt,
            severity: severity, source: .packetCapture,
            detail: detail,
            tcpFlags: tcpFlags
        )
    }

    // MARK: - TCP flags

    static let fin: UInt8 = 0x01, syn: UInt8 = 0x02, rst: UInt8 = 0x04, psh: UInt8 = 0x08
    static let ack: UInt8 = 0x10, urg: UInt8 = 0x20, ece: UInt8 = 0x40, cwr: UInt8 = 0x80

    /// Human-readable flag set, e.g. `SYN`, `SYN+ACK`, `FIN+PSH+URG`; `NONE`
    /// when no flag is set.
    public static func flagNames(_ flags: UInt8) -> String {
        let table: [(UInt8, String)] = [
            (syn, "SYN"), (ack, "ACK"), (fin, "FIN"), (rst, "RST"),
            (psh, "PSH"), (urg, "URG"), (ece, "ECE"), (cwr, "CWR")
        ]
        let names = table.filter { flags & $0.0 != 0 }.map(\.1)
        return names.isEmpty ? "NONE" : names.joined(separator: "+")
    }

    /// Names a flag combination that never occurs in a legitimate connection
    /// (so it is safe to call it an inbound probe), or `nil` for ordinary
    /// packets. Deterministic — no connection-state tracking needed.
    public static func probeKind(_ flags: UInt8) -> String? {
        let control = flags & 0x3F   // ignore ECE/CWR
        if control == 0 { return "NULL scan (no flags)" }
        if flags & syn != 0, flags & fin != 0 { return "SYN+FIN" }
        if flags & syn != 0, flags & rst != 0 { return "SYN+RST" }
        if control & (fin | psh | urg) == (fin | psh | urg) { return "XMAS scan (FIN+PSH+URG)" }
        if flags & fin != 0, flags & ack == 0 { return "FIN scan (FIN without ACK)" }
        return nil
    }

    /// Multicast (224.0.0.0/4, ff00::/8) or limited-broadcast destination.
    static func isMulticastOrBroadcast(_ ip: String) -> Bool {
        if ip == "255.255.255.255" { return true }
        if ip.hasPrefix("ff") || ip.hasPrefix("FF") { return ip.contains(":") }
        if let first = ip.split(separator: ".").first, let n = Int(first), (224...239).contains(n) { return true }
        return false
    }

    /// macOS dynamic/ephemeral port range starts here.
    static let ephemeralPortStart = 49152

    /// Heuristic (no connection-state tracking) that keeps only genuine inbound
    /// UDP requests and drops replies to our own outbound traffic. A reply has
    /// the well-known service on the SOURCE side and lands on a local client
    /// port; a request targets a service port on THIS machine.
    ///
    /// Drops when:
    ///  - the destination is a local ephemeral port (≥ 49152), or
    ///  - the source is a service port and the destination is not (e.g. a DNS
    ///    reply `:53 → :20105`, or QUIC `:443 → :51948`).
    static func isInboundUDPRequest(srcPort: Int, dstPort: Int) -> Bool {
        if dstPort >= ephemeralPortStart { return false }
        let sourceIsService = srcPort < 1024 || ServiceNames.name(for: srcPort) != nil
        let destinationIsService = dstPort < 1024 || ServiceNames.name(for: dstPort) != nil
        if sourceIsService && !destinationIsService { return false }
        return true
    }

    /// ICMPv4 types that are replies/errors to our own outbound traffic (dropped
    /// so only inbound-initiated ICMP is reported): echo reply, dest unreachable,
    /// source quench, redirect, time exceeded, parameter problem, timestamp reply.
    static let icmpv4ReplyTypes: Set<UInt8> = [0, 3, 4, 5, 11, 12, 14, 16, 18]

    /// ICMPv6 reply/error types: dest unreachable, packet too big, time exceeded,
    /// parameter problem, echo reply, redirect.
    static let icmpv6ReplyTypes: Set<UInt8> = [1, 2, 3, 4, 129, 137]

    // Human-readable names for the most common ICMP types (informational).
    private static func icmpv4Detail(type: UInt8) -> String {
        switch type {
        case 0:  return "ICMP echo reply"
        case 3:  return "ICMP destination unreachable"
        case 5:  return "ICMP redirect"
        case 8:  return "ICMP echo request (ping)"
        case 11: return "ICMP time exceeded"
        case 13: return "ICMP timestamp request"
        default: return "ICMP type \(type)"
        }
    }

    private static func icmpv6Detail(type: UInt8) -> String {
        switch type {
        case 128: return "ICMPv6 echo request (ping)"
        case 129: return "ICMPv6 echo reply"
        case 1:   return "ICMPv6 destination unreachable"
        case 133: return "ICMPv6 router solicitation"
        case 135: return "ICMPv6 neighbor solicitation"
        default:  return "ICMPv6 type \(type)"
        }
    }

    // MARK: - Helpers

    private func isLocalOrLoopback(_ ip: String) -> Bool {
        if localIPs.contains(ip) { return true }
        if ip == "::1" || ip.hasPrefix("127.") { return true }
        return false
    }

    private func be16(_ pkt: UnsafeRawBufferPointer, _ i: Int) -> UInt16 {
        UInt16(pkt[i]) << 8 | UInt16(pkt[i + 1])
    }

    private func ipv4String(_ pkt: UnsafeRawBufferPointer, _ i: Int) -> String {
        "\(pkt[i]).\(pkt[i + 1]).\(pkt[i + 2]).\(pkt[i + 3])"
    }

    private func ipv6String(_ pkt: UnsafeRawBufferPointer, _ i: Int) -> String {
        var addr = in6_addr()
        withUnsafeMutableBytes(of: &addr) { raw in
            for k in 0..<16 { raw[k] = pkt[i + k] }
        }
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard let cstr = inet_ntop(AF_INET6, &addr, &buf, socklen_t(buf.count)) else { return "?" }
        return String(cString: cstr)
    }
}
