import Foundation

/// Rules that decide which recorded events also raise a notification.
/// Every event is always recorded in the table and history; rules only affect
/// notifications.
public struct NotificationRules: Sendable, Codable, Equatable {

    /// Which sources may raise a notification.
    public enum Sources: String, Sendable, Codable, CaseIterable {
        /// Any source address.
        case all
        /// Only addresses outside the local network (Public / CGNAT).
        case outsideLocalNetwork
        /// Only addresses on the local network (LAN / Link-local).
        case localNetworkOnly

        public var label: String {
            switch self {
            case .all: return "Any source"
            case .outsideLocalNetwork: return "Outside my network only"
            case .localNetworkOnly: return "My local network only"
            }
        }
    }

    /// Minimum seconds between notifications for the same source, port and
    /// protocol. `0` notifies for every connection.
    public var cooldownSeconds: Int
    /// Burst guard: at most this many notifications per `burstWindowSeconds`
    /// across all sources, so a port scan can never flood the screen.
    /// `0` disables the guard. Held-back events are still recorded and are
    /// counted in the next notification that is allowed through.
    public var burstLimit: Int
    public var burstWindowSeconds: Int
    public var sources: Sources
    /// Notify only for these destination ports. Empty = every port.
    public var onlyPorts: Set<Int>
    /// Never notify for these destination ports (applied after `onlyPorts`).
    public var mutedPorts: Set<Int>

    public init(
        cooldownSeconds: Int = 3,
        burstLimit: Int = 5,
        burstWindowSeconds: Int = 10,
        sources: Sources = .all,
        onlyPorts: Set<Int> = [],
        mutedPorts: Set<Int> = []
    ) {
        self.cooldownSeconds = cooldownSeconds
        self.burstLimit = burstLimit
        self.burstWindowSeconds = burstWindowSeconds
        self.sources = sources
        self.onlyPorts = onlyPorts
        self.mutedPorts = mutedPorts
    }

    public static let standard = NotificationRules()

    // Missing keys (settings saved by an older build) fall back to defaults.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let d = NotificationRules()
        cooldownSeconds = try c.decodeIfPresent(Int.self, forKey: .cooldownSeconds) ?? d.cooldownSeconds
        burstLimit = try c.decodeIfPresent(Int.self, forKey: .burstLimit) ?? d.burstLimit
        burstWindowSeconds = try c.decodeIfPresent(Int.self, forKey: .burstWindowSeconds) ?? d.burstWindowSeconds
        sources = try c.decodeIfPresent(Sources.self, forKey: .sources) ?? d.sources
        onlyPorts = try c.decodeIfPresent(Set<Int>.self, forKey: .onlyPorts) ?? d.onlyPorts
        mutedPorts = try c.decodeIfPresent(Set<Int>.self, forKey: .mutedPorts) ?? d.mutedPorts
    }

    /// Whether `event` passes the source and port rules (cooldown is applied
    /// separately, because it needs per-source state).
    public func allows(_ event: IncomingEvent) -> Bool {
        if !onlyPorts.isEmpty, !onlyPorts.contains(event.dstPort) { return false }
        if mutedPorts.contains(event.dstPort) { return false }

        switch sources {
        case .all:
            return true
        case .outsideLocalNetwork:
            let category = event.ipCategory ?? IPClassifier.category(for: event.srcIP)
            return category == "Public" || category == "CGNAT"
        case .localNetworkOnly:
            let category = event.ipCategory ?? IPClassifier.category(for: event.srcIP)
            return category == "LAN" || category == "Link-local"
        }
    }

    /// Parses a comma/space separated list of ports ("22, 80 443").
    public static func parsePorts(_ text: String) -> Set<Int> {
        Set(text.split(whereSeparator: { ", ;".contains($0) })
            .compactMap { Int($0) }
            .filter { (1...65535).contains($0) })
    }
}
