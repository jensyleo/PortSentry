import Testing
import Foundation
@testable import PortSentryCore

@Suite("Capture interface")
struct InterfaceTests {

    @Test("Events carry the interface they were captured on, through resolution and the database")
    func stampedAndStored() async throws {
        let parser = PacketParser(localIPs: ["192.168.1.20"], interface: "en0")
        var pkt = [UInt8](repeating: 0, count: 12) + [0x08, 0x00]
        var ip = [UInt8](repeating: 0, count: 20); ip[0] = 0x45; ip[9] = 6
        ip[12...15] = [192, 168, 1, 55]; ip[16...19] = [192, 168, 1, 20]
        var t = [UInt8](repeating: 0, count: 20); t[3] = 22; t[12] = 0x50; t[13] = 0x02
        pkt += ip + t
        let e = try #require(parser.parse(bytes: pkt, link: .ethernet))
        #expect(e.interface == "en0")
        #expect(e.resolved(action: .accepted).interface == "en0")
        #expect(e.enriched(service: "SSH").interface == "en0")

        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("ps-\(UUID().uuidString).sqlite")
        let store = try EventStore(url: dir)
        try await store.insert(e)
        #expect(try await store.recent(limit: 1).first?.interface == "en0")
        try? FileManager.default.removeItem(at: dir)
    }

    @Test("An older helper that sends no interface still decodes")
    func oldEventDecodes() throws {
        let e = IncomingEvent(srcIP: "1.1.1.1", srcPort: 1, dstIP: "2.2.2.2", dstPort: 2,
                              proto: .tcp, action: .attempt, severity: .info, source: .packetCapture)
        var json = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(e)) as? [String: Any])
        json.removeValue(forKey: "interface")
        let data = try JSONSerialization.data(withJSONObject: json)
        #expect(try JSONDecoder().decode(IncomingEvent.self, from: data).interface == nil)
    }

    @Test("The label adds the system's display name when there is one")
    func label() {
        #expect(InterfaceNames.label(for: "en0").hasPrefix("en0"))
        #expect(InterfaceNames.label(for: "zz9") == "zz9")
    }
}
