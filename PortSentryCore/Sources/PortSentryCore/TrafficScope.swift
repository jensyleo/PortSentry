import Foundation

/// Tells discovery traffic (multicast, broadcast) from traffic aimed at this Mac.
public enum TrafficScope {

    private static let lock = NSLock()
    nonisolated(unsafe) private static var cached: (set: Set<String>, at: Date)?

    /// Directed-broadcast addresses of the local subnets, refreshed at most every
    /// 30 s so a network change is picked up without querying per event.
    public static func subnetBroadcasts(now: Date = Date()) -> Set<String> {
        lock.withLock {
            if let c = cached, now.timeIntervalSince(c.at) < 30 { return c.set }
            let fresh = NetworkInterface.broadcastAddresses()
            cached = (fresh, now)
            return fresh
        }
    }

    public enum Kind: Sendable { case broadcast, multicast }

    /// Whether the destination is a broadcast address (255.255.255.255 or the subnet's,
    /// e.g. 192.168.1.255), a multicast group (224.0.0.0/4, ff00::/8), or neither.
    public static func kind(of ip: String, subnetBroadcasts: Set<String>? = nil) -> Kind? {
        if ip == "255.255.255.255" { return .broadcast }
        if ip.contains(":") { return ip.lowercased().hasPrefix("ff") ? .multicast : nil }
        if let first = ip.split(separator: ".").first, let n = Int(first), (224...239).contains(n) {
            return .multicast
        }
        return (subnetBroadcasts ?? Self.subnetBroadcasts()).contains(ip) ? .broadcast : nil
    }

    public static func isBroadcastOrMulticast(_ ip: String,
                                              subnetBroadcasts: Set<String>? = nil) -> Bool {
        kind(of: ip, subnetBroadcasts: subnetBroadcasts) != nil
    }
}

/// Which discovery traffic to drop, chosen separately for TCP, UDP and ICMP.
/// Everything is on by default.
public struct DiscoveryFilter: Sendable, Codable, Equatable {
    public var tcpBroadcast = true, tcpMulticast = true
    public var udpBroadcast = true, udpMulticast = true
    public var icmpBroadcast = true, icmpMulticast = true

    public init() {}

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        tcpBroadcast = try c.decodeIfPresent(Bool.self, forKey: .tcpBroadcast) ?? true
        tcpMulticast = try c.decodeIfPresent(Bool.self, forKey: .tcpMulticast) ?? true
        udpBroadcast = try c.decodeIfPresent(Bool.self, forKey: .udpBroadcast) ?? true
        udpMulticast = try c.decodeIfPresent(Bool.self, forKey: .udpMulticast) ?? true
        icmpBroadcast = try c.decodeIfPresent(Bool.self, forKey: .icmpBroadcast) ?? true
        icmpMulticast = try c.decodeIfPresent(Bool.self, forKey: .icmpMulticast) ?? true
    }

    public func ignores(proto: NetworkProtocol, kind: TrafficScope.Kind) -> Bool {
        switch (proto, kind) {
        case (.tcp, .broadcast): return tcpBroadcast
        case (.tcp, .multicast): return tcpMulticast
        case (.udp, .broadcast): return udpBroadcast
        case (.udp, .multicast): return udpMulticast
        case (.icmp, .broadcast): return icmpBroadcast
        case (.icmp, .multicast): return icmpMulticast
        }
    }

    /// `true` if the event is discovery traffic this filter drops.
    public func ignores(_ event: IncomingEvent, subnetBroadcasts: Set<String>? = nil) -> Bool {
        guard let kind = TrafficScope.kind(of: event.dstIP, subnetBroadcasts: subnetBroadcasts) else { return false }
        return ignores(proto: event.proto, kind: kind)
    }
}
