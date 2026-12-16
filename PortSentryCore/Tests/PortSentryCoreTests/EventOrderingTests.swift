import Foundation
import Testing
@testable import PortSentryCore

@Suite("EventOrdering")
struct EventOrderingTests {
    private func event(port: Int, at t: TimeInterval) -> IncomingEvent {
        IncomingEvent(timestamp: Date(timeIntervalSince1970: t), srcIP: "10.0.0.2", srcPort: 40000,
                      dstIP: "10.0.0.1", dstPort: port, proto: .tcp, action: .attempt,
                      severity: .info, source: .packetCapture)
    }

    @Test("Same second: ports ascending; newer seconds stay on top")
    func sortsByPortWithinASecond() {
        let events = [event(port: 80, at: 1001.2),                         // newest second
                      event(port: 30, at: 1000.9), event(port: 21, at: 1000.5),
                      event(port: 25, at: 1000.1)]
        #expect(EventOrdering.forDisplay(events).map(\.dstPort) == [80, 21, 25, 30])
    }

    @Test("Same second and port keep their incoming order")
    func stableForSamePort() {
        let a = event(port: 22, at: 5.9), b = event(port: 22, at: 5.1)
        let out = EventOrdering.forDisplay([a, b])
        #expect(out[0].id == a.id && out[1].id == b.id)
    }
}
