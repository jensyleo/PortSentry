import Foundation

/// Detection engine. Receives raw attempt/connection events and decides:
///  - what severity to assign (sensitive port → warning),
///  - whether an IP is performing a **port scan** or a **flood**.
///
/// It is an `actor`: it keeps per-IP state (sliding windows) and can be fed
/// concurrently by several capture sources.
public actor DetectionEngine {

    private var config: MonitorConfiguration

    /// Recent history per source IP: (time, destinationPort).
    private var recentByIP: [String: [(time: Date, port: Int)]] = [:]

    /// IPs already alerted for a scan within the window, so the same alert is
    /// not repeated on every packet.
    private var scanAlertedUntil: [String: Date] = [:]
    private var floodAlertedUntil: [String: Date] = [:]

    public init(config: MonitorConfiguration) {
        self.config = config
    }

    public func update(config: MonitorConfiguration) {
        self.config = config
    }

    /// Result of processing an event: the (possibly re-classified) event plus
    /// the derived alerts (scan / flood).
    public struct Outcome: Sendable {
        public let primary: IncomingEvent?
        public let alerts: [IncomingEvent]
    }

    /// Processes an inbound event and returns the normalized event + alerts.
    public func process(_ event: IncomingEvent, now: Date = Date()) -> Outcome {
        // Ignore list: drop entirely.
        if config.ignoredIPs.contains(event.srcIP) {
            return Outcome(primary: nil, alerts: [])
        }

        let whitelisted = config.whitelistedIPs.contains(event.srcIP)

        // Re-classify severity based on sensitive port (unless whitelisted).
        let severity = classifySeverity(for: event, whitelisted: whitelisted)
        let primary = event.withSeverity(severity)

        // Whitelisted IPs do not trigger scan/flood heuristics.
        guard !whitelisted else {
            return Outcome(primary: primary, alerts: [])
        }

        record(ip: event.srcIP, port: event.dstPort, at: now)
        prune(ip: event.srcIP, now: now)

        var alerts: [IncomingEvent] = []
        if let scan = detectPortScan(for: event, now: now) { alerts.append(scan) }
        if let flood = detectFlood(for: event, now: now) { alerts.append(flood) }

        return Outcome(primary: primary, alerts: alerts)
    }

    // MARK: - Classification

    private func classifySeverity(for event: IncomingEvent, whitelisted: Bool) -> Severity {
        if whitelisted { return .info }
        switch event.action {
        case .blocked, .portScan, .flood:
            return .critical
        case .attempt, .connected, .refused, .accepted, .rejected, .unanswered:
            return config.sensitivePorts.contains(event.dstPort) ? .warning : .info
        }
    }

    // MARK: - Per-IP state

    private func record(ip: String, port: Int, at now: Date) {
        recentByIP[ip, default: []].append((now, port))
    }

    private func prune(ip: String, now: Date) {
        let cutoff = now.addingTimeInterval(-config.portScanWindowSeconds)
        if var hits = recentByIP[ip] {
            hits.removeAll { $0.time < cutoff }
            if hits.isEmpty { recentByIP[ip] = nil } else { recentByIP[ip] = hits }
        }
    }

    // MARK: - Heuristics

    private func detectPortScan(for event: IncomingEvent, now: Date) -> IncomingEvent? {
        guard let hits = recentByIP[event.srcIP] else { return nil }
        let distinctPorts = Set(hits.map(\.port))
        guard distinctPorts.count >= config.portScanThreshold else { return nil }

        // Do not repeat the alert if one was already emitted within the window.
        if let until = scanAlertedUntil[event.srcIP], until > now { return nil }
        scanAlertedUntil[event.srcIP] = now.addingTimeInterval(config.portScanWindowSeconds)

        let span = timeSpan(of: hits)
        let detail = "\(distinctPorts.count) ports in \(String(format: "%.0f", span)) s · \(hits.count) attempts"
        return IncomingEvent(
            timestamp: now,
            srcIP: event.srcIP,
            srcPort: event.srcPort,
            dstIP: event.dstIP,
            dstPort: event.dstPort,
            proto: event.proto,
            action: .portScan,
            severity: .critical,
            source: .detection,
            detail: detail
        )
    }

    private func detectFlood(for event: IncomingEvent, now: Date) -> IncomingEvent? {
        guard let hits = recentByIP[event.srcIP] else { return nil }
        // Connections in the last second.
        let lastSecond = hits.filter { $0.time >= now.addingTimeInterval(-1) }
        guard lastSecond.count >= config.floodThreshold else { return nil }

        if let until = floodAlertedUntil[event.srcIP], until > now { return nil }
        floodAlertedUntil[event.srcIP] = now.addingTimeInterval(1)

        let detail = "\(lastSecond.count) connections/s"
        return IncomingEvent(
            timestamp: now,
            srcIP: event.srcIP,
            srcPort: event.srcPort,
            dstIP: event.dstIP,
            dstPort: event.dstPort,
            proto: event.proto,
            action: .flood,
            severity: .critical,
            source: .detection,
            detail: detail
        )
    }

    private func timeSpan(of hits: [(time: Date, port: Int)]) -> TimeInterval {
        guard let first = hits.map(\.time).min(), let last = hits.map(\.time).max() else { return 0 }
        return last.timeIntervalSince(first)
    }
}

private extension IncomingEvent {
    func withSeverity(_ newSeverity: Severity) -> IncomingEvent {
        IncomingEvent(
            id: id, timestamp: timestamp, srcIP: srcIP, srcPort: srcPort,
            dstIP: dstIP, dstPort: dstPort, proto: proto, action: action,
            severity: newSeverity, source: source, detail: detail
        )
    }
}
