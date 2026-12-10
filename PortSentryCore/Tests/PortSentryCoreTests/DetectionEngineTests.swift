import Testing
import Foundation
@testable import PortSentryCore

@Suite("DetectionEngine")
struct DetectionEngineTests {

    private func event(ip: String, port: Int) -> IncomingEvent {
        IncomingEvent(srcIP: ip, srcPort: 5000, dstIP: "self", dstPort: port,
                      proto: .tcp, action: .attempt, severity: .info, source: .honeypot)
    }

    @Test("Sensitive port raises severity to warning")
    func sensitivePortWarning() async {
        let engine = DetectionEngine(config: .default)
        let outcome = await engine.process(event(ip: "10.0.0.1", port: 22))
        #expect(outcome.primary?.severity == .warning)
    }

    @Test("Non-sensitive port stays at info")
    func nonSensitiveInfo() async {
        let engine = DetectionEngine(config: .default)
        let outcome = await engine.process(event(ip: "10.0.0.2", port: 61000))
        #expect(outcome.primary?.severity == .info)
    }

    @Test("Detects a port scan when the distinct-port threshold is exceeded")
    func detectsPortScan() async {
        var config = MonitorConfiguration.default
        config.portScanThreshold = 5
        config.portScanWindowSeconds = 10
        let engine = DetectionEngine(config: config)

        let base = Date()
        var alerts: [IncomingEvent] = []
        for (i, port) in [21, 22, 23, 25, 80, 443].enumerated() {
            let outcome = await engine.process(
                event(ip: "185.1.1.1", port: port),
                now: base.addingTimeInterval(Double(i))
            )
            alerts.append(contentsOf: outcome.alerts)
        }
        #expect(alerts.contains { $0.action == .portScan })
    }

    @Test("Whitelisted IP does not trigger alerts")
    func whitelistSuppresses() async {
        var config = MonitorConfiguration.default
        config.portScanThreshold = 3
        config.whitelistedIPs = ["10.0.0.9"]
        let engine = DetectionEngine(config: config)

        let base = Date()
        var alerts: [IncomingEvent] = []
        for (i, port) in [21, 22, 23, 25].enumerated() {
            let outcome = await engine.process(
                event(ip: "10.0.0.9", port: port),
                now: base.addingTimeInterval(Double(i))
            )
            alerts.append(contentsOf: outcome.alerts)
        }
        #expect(alerts.isEmpty)
    }

    @Test("Ignored IP produces no event")
    func ignoredDropped() async {
        var config = MonitorConfiguration.default
        config.ignoredIPs = ["1.2.3.4"]
        let engine = DetectionEngine(config: config)
        let outcome = await engine.process(event(ip: "1.2.3.4", port: 22))
        #expect(outcome.primary == nil)
    }
}
