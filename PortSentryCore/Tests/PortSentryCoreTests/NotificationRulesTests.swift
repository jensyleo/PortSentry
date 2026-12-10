import Foundation
import Testing
@testable import PortSentryCore

@Suite("NotificationRules")
struct NotificationRulesTests {
    private func event(src: String = "203.0.113.9", port: Int = 22) -> IncomingEvent {
        IncomingEvent(srcIP: src, srcPort: 50000, dstIP: "192.168.1.2", dstPort: port,
                      proto: .tcp, action: .attempt, severity: .info, source: .packetCapture)
    }

    @Test("Default rules allow everything")
    func defaults() {
        #expect(NotificationRules.standard.allows(event()))
        #expect(NotificationRules.standard.cooldownSeconds == 3)
    }

    @Test("Only-ports and muted-ports filter by destination port")
    func ports() {
        let only = NotificationRules(onlyPorts: [22])
        #expect(only.allows(event(port: 22)))
        #expect(!only.allows(event(port: 80)))
        let muted = NotificationRules(mutedPorts: [5353])
        #expect(!muted.allows(event(port: 5353)))
        #expect(muted.allows(event(port: 22)))
    }

    @Test("Source rules separate local network from outside")
    func sources() {
        let outside = NotificationRules(sources: .outsideLocalNetwork)
        #expect(outside.allows(event(src: "203.0.113.9")))
        #expect(!outside.allows(event(src: "192.168.1.50")))
        let local = NotificationRules(sources: .localNetworkOnly)
        #expect(local.allows(event(src: "10.0.0.7")))
        #expect(!local.allows(event(src: "203.0.113.9")))
    }

    @Test("Port list parsing ignores junk and out-of-range values")
    func parsing() {
        #expect(NotificationRules.parsePorts("22, 80 443;abc,0,70000") == [22, 80, 443])
    }

    @Test("Old saved configuration without rules still decodes")
    func legacyDecode() throws {
        let json = #"{"ignoredIPs":["1.2.3.4"],"notificationsEnabled":false}"#.data(using: .utf8)!
        let config = try JSONDecoder().decode(MonitorConfiguration.self, from: json)
        #expect(config.ignoredIPs == ["1.2.3.4"])
        #expect(config.notificationsEnabled == false)
        #expect(config.notificationRules == .standard)
    }
}
