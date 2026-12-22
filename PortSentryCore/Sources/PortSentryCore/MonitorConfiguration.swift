import Foundation

/// Monitor and detection-engine configuration.
/// `Sendable` so it can cross isolation boundaries (actors).
public struct MonitorConfiguration: Sendable, Codable, Equatable {

    // MARK: Capture

    /// Network interface to capture (e.g. "en0"). `nil` = default route.
    public var captureInterface: String?
    /// Which interfaces to capture on: every active one (default) or the user's choice.
    public var captureSelection: CaptureSelection

    // MARK: Honeypot (later phase, currently unused)

    /// TCP ports the app opens as a honeypot to detect attempts.
    /// Only ports not already in use by another service can be opened.
    public var honeypotTCPPorts: [Int]

    /// UDP ports to watch as a honeypot.
    public var honeypotUDPPorts: [Int]

    // MARK: Detection

    /// Window (seconds) used to evaluate a port scan.
    public var portScanWindowSeconds: TimeInterval
    /// Minimum number of distinct ports from one IP to flag a port scan.
    public var portScanThreshold: Int
    /// Minimum number of connections per second from one IP to flag a flood.
    public var floodThreshold: Int

    /// Sensitive ports: any attempt raises at least a warning.
    public var sensitivePorts: Set<Int>

    // MARK: Lists

    /// IPs to ignore entirely (no events generated).
    public var ignoredIPs: Set<String>
    /// Whitelist: trusted IPs (recorded as info, never alert).
    public var whitelistedIPs: Set<String>

    /// Which broadcast / multicast traffic (mDNS, SSDP, NetBIOS, discovery chatter) to
    /// drop, per protocol. Everything on by default.
    public var discoveryFilter: DiscoveryFilter

    /// ICMP message kinds to report. Requests aimed at this Mac by default.
    public var icmpKinds: Set<ICMPKind>

    // MARK: Alerts

    public var notificationsEnabled: Bool
    public var soundEnabled: Bool
    /// Minimum severity required to emit a system notification.
    public var minimumNotificationSeverity: Severity
    /// Which events raise a notification, and how often.
    public var notificationRules: NotificationRules

    public init(
        captureInterface: String? = nil,
        captureSelection: CaptureSelection = .automatic,
        honeypotTCPPorts: [Int] = MonitorConfiguration.defaultSensitivePorts.sorted(),
        honeypotUDPPorts: [Int] = [],
        portScanWindowSeconds: TimeInterval = 5,
        portScanThreshold: Int = 10,
        floodThreshold: Int = 20,
        sensitivePorts: Set<Int> = MonitorConfiguration.defaultSensitivePorts,
        ignoredIPs: Set<String> = [],
        whitelistedIPs: Set<String> = [],
        discoveryFilter: DiscoveryFilter = DiscoveryFilter(),
        icmpKinds: Set<ICMPKind> = ICMPKind.defaultEnabledSet,
        notificationsEnabled: Bool = true,
        soundEnabled: Bool = false,
        minimumNotificationSeverity: Severity = .warning,
        notificationRules: NotificationRules = .standard
    ) {
        self.captureInterface = captureInterface
        self.captureSelection = captureSelection
        self.honeypotTCPPorts = honeypotTCPPorts
        self.honeypotUDPPorts = honeypotUDPPorts
        self.portScanWindowSeconds = portScanWindowSeconds
        self.portScanThreshold = portScanThreshold
        self.floodThreshold = floodThreshold
        self.sensitivePorts = sensitivePorts
        self.ignoredIPs = ignoredIPs
        self.whitelistedIPs = whitelistedIPs
        self.discoveryFilter = discoveryFilter
        self.icmpKinds = icmpKinds
        self.notificationsEnabled = notificationsEnabled
        self.soundEnabled = soundEnabled
        self.minimumNotificationSeverity = minimumNotificationSeverity
        self.notificationRules = notificationRules
    }

    // Custom decoding so settings saved before a field existed still load
    // (missing keys fall back to defaults instead of discarding everything).
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let d = MonitorConfiguration()
        captureInterface = try c.decodeIfPresent(String.self, forKey: .captureInterface)
        captureSelection = try c.decodeIfPresent(CaptureSelection.self, forKey: .captureSelection) ?? d.captureSelection
        honeypotTCPPorts = try c.decodeIfPresent([Int].self, forKey: .honeypotTCPPorts) ?? d.honeypotTCPPorts
        honeypotUDPPorts = try c.decodeIfPresent([Int].self, forKey: .honeypotUDPPorts) ?? d.honeypotUDPPorts
        portScanWindowSeconds = try c.decodeIfPresent(TimeInterval.self, forKey: .portScanWindowSeconds) ?? d.portScanWindowSeconds
        portScanThreshold = try c.decodeIfPresent(Int.self, forKey: .portScanThreshold) ?? d.portScanThreshold
        floodThreshold = try c.decodeIfPresent(Int.self, forKey: .floodThreshold) ?? d.floodThreshold
        sensitivePorts = try c.decodeIfPresent(Set<Int>.self, forKey: .sensitivePorts) ?? d.sensitivePorts
        ignoredIPs = try c.decodeIfPresent(Set<String>.self, forKey: .ignoredIPs) ?? d.ignoredIPs
        whitelistedIPs = try c.decodeIfPresent(Set<String>.self, forKey: .whitelistedIPs) ?? d.whitelistedIPs
        discoveryFilter = try c.decodeIfPresent(DiscoveryFilter.self, forKey: .discoveryFilter) ?? d.discoveryFilter
        icmpKinds = try c.decodeIfPresent(Set<ICMPKind>.self, forKey: .icmpKinds) ?? d.icmpKinds
        notificationsEnabled = try c.decodeIfPresent(Bool.self, forKey: .notificationsEnabled) ?? d.notificationsEnabled
        soundEnabled = try c.decodeIfPresent(Bool.self, forKey: .soundEnabled) ?? d.soundEnabled
        minimumNotificationSeverity = try c.decodeIfPresent(Severity.self, forKey: .minimumNotificationSeverity) ?? d.minimumNotificationSeverity
        notificationRules = try c.decodeIfPresent(NotificationRules.self, forKey: .notificationRules) ?? d.notificationRules
    }

    /// Initial sensitive ports per the spec.
    public static let defaultSensitivePorts: Set<Int> =
        [22, 23, 25, 53, 80, 135, 139, 443, 445, 3306, 3389, 5432, 5900]

    public static let `default` = MonitorConfiguration()
}
