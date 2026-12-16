import Foundation
import Testing
@testable import PortSentryCore

@Suite("NotificationGate")
struct NotificationGateTests {
    private let t0 = Date(timeIntervalSince1970: 1_000_000)

    private func event(src: String = "203.0.113.9", port: Int = 22) -> IncomingEvent {
        IncomingEvent(srcIP: src, srcPort: 50000, dstIP: "192.168.1.2", dstPort: port,
                      proto: .tcp, action: .attempt, severity: .info, source: .packetCapture)
    }

    @Test("First connection notifies; repeats inside 3 s are held back")
    func cooldown() {
        var gate = NotificationGate()
        let rules = NotificationRules(cooldownSeconds: 3, burstLimit: 0)
        #expect(gate.evaluate(event(), rules: rules, now: t0).verdict == .notify)
        #expect(gate.evaluate(event(), rules: rules, now: t0.addingTimeInterval(1)).verdict == .repeated)
        #expect(gate.evaluate(event(), rules: rules, now: t0.addingTimeInterval(2.9)).verdict == .repeated)
    }

    @Test("After the cooldown it notifies again and reports how many repeats were held back")
    func repeatsReported() {
        var gate = NotificationGate()
        let rules = NotificationRules(cooldownSeconds: 3, burstLimit: 0)
        _ = gate.evaluate(event(), rules: rules, now: t0)
        _ = gate.evaluate(event(), rules: rules, now: t0.addingTimeInterval(1))
        _ = gate.evaluate(event(), rules: rules, now: t0.addingTimeInterval(2))
        let d = gate.evaluate(event(), rules: rules, now: t0.addingTimeInterval(3.1))
        #expect(d.verdict == .notify)
        #expect(d.repeatsHeldBack == 2)
    }

    @Test("Different source or port is a different connection")
    func distinctKeys() {
        var gate = NotificationGate()
        let rules = NotificationRules(cooldownSeconds: 3, burstLimit: 0)
        #expect(gate.evaluate(event(), rules: rules, now: t0).shouldNotify)
        #expect(gate.evaluate(event(src: "198.51.100.1"), rules: rules, now: t0).shouldNotify)
        #expect(gate.evaluate(event(port: 80), rules: rules, now: t0).shouldNotify)
    }

    @Test("Cooldown 0 notifies every connection")
    func everyConnection() {
        var gate = NotificationGate()
        let rules = NotificationRules(cooldownSeconds: 0, burstLimit: 0)
        for i in 0..<5 {
            #expect(gate.evaluate(event(), rules: rules, now: t0.addingTimeInterval(Double(i) * 0.1)).shouldNotify)
        }
    }

    @Test("Burst guard caps notifications across sources and reports the rest")
    func burstGuard() {
        var gate = NotificationGate()
        let rules = NotificationRules(cooldownSeconds: 3, burstLimit: 3, burstWindowSeconds: 10)
        var notified = 0
        // A port scan: 10 different ports within one second.
        for port in 1...10 {
            if gate.evaluate(event(port: port), rules: rules, now: t0.addingTimeInterval(Double(port) * 0.1)).shouldNotify {
                notified += 1
            }
        }
        #expect(notified == 3)
        // Once the window passes, the next one is allowed and reports the held-back count.
        let d = gate.evaluate(event(port: 99), rules: rules, now: t0.addingTimeInterval(12))
        #expect(d.verdict == .notify)
        #expect(d.othersHeldBack == 7)
    }

    @Test("Filtered events never notify and never count as repeats")
    func filtered() {
        var gate = NotificationGate()
        let rules = NotificationRules(cooldownSeconds: 3, onlyPorts: [22])
        #expect(gate.evaluate(event(port: 80), rules: rules, now: t0).verdict == .filtered)
        #expect(gate.evaluate(event(port: 22), rules: rules, now: t0).shouldNotify)
    }

    @Test("30 insistent attempts at one port: one notice, the rest held back, then \"+N repeats\"")
    func insistentAttempts() {
        var gate = NotificationGate()
        let rules = NotificationRules(cooldownSeconds: 3, burstLimit: 0)
        var notified = 0
        for i in 0..<30 {
            // 30 attempts spread over 2.9 s — all inside one cooldown window
            let d = gate.evaluate(event(port: 9999), rules: rules, now: t0.addingTimeInterval(Double(i) * 0.1))
            if d.verdict == .notify { notified += 1 }
        }
        #expect(notified == 1)
        let next = gate.evaluate(event(port: 9999), rules: rules, now: t0.addingTimeInterval(3.5))
        #expect(next.verdict == .notify)
        #expect(next.repeatsHeldBack == 29)
    }
}
