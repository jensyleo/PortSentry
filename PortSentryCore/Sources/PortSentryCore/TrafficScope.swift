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

    /// `true` for multicast (224.0.0.0/4, ff00::/8), limited broadcast
    /// (255.255.255.255) and the subnet broadcast (e.g. 192.168.1.255).
    public static func isBroadcastOrMulticast(_ ip: String,
                                              subnetBroadcasts: Set<String>? = nil) -> Bool {
        if ip == "255.255.255.255" { return true }
        if ip.contains(":") { return ip.lowercased().hasPrefix("ff") }
        if let first = ip.split(separator: ".").first, let n = Int(first), (224...239).contains(n) {
            return true
        }
        return (subnetBroadcasts ?? Self.subnetBroadcasts()).contains(ip)
    }
}
