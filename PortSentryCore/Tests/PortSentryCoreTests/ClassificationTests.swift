import Testing
import Foundation
@testable import PortSentryCore

@Suite("IP classification and filters")
struct ClassificationTests {

    @Test func ipv4Categories() {
        let expected: [String: String] = [
            "127.0.0.1": "Loopback", "10.1.2.3": "LAN", "172.16.0.1": "LAN", "172.31.255.1": "LAN",
            "172.32.0.1": "Public", "192.168.1.9": "LAN", "169.254.1.1": "Link-local",
            "100.64.0.1": "CGNAT", "224.0.0.251": "Multicast", "255.255.255.255": "Broadcast",
            "0.0.0.0": "Unspecified", "8.8.8.8": "Public", "not-an-ip": "Unknown",
        ]
        for (ip, category) in expected { #expect(IPClassifier.category(for: ip) == category, "\(ip)") }
    }

    @Test func ipv6Categories() {
        #expect(IPClassifier.category(for: "::1") == "Loopback")
        #expect(IPClassifier.category(for: "fe80::1") == "Link-local")
        #expect(IPClassifier.category(for: "ff02::fb") == "Multicast")
        #expect(IPClassifier.category(for: "fd12::1") == "LAN")
        #expect(IPClassifier.category(for: "2001:db8::1") == "Public")
    }

    @Test func broadcastAndMulticastDestinations() {
        let subnet: Set<String> = ["192.168.1.255"]
        #expect(TrafficScope.kind(of: "255.255.255.255", subnetBroadcasts: subnet) == .broadcast)
        #expect(TrafficScope.kind(of: "192.168.1.255", subnetBroadcasts: subnet) == .broadcast)
        #expect(TrafficScope.kind(of: "224.0.0.251", subnetBroadcasts: subnet) == .multicast)
        #expect(TrafficScope.kind(of: "ff02::1", subnetBroadcasts: subnet) == .multicast)
        #expect(TrafficScope.kind(of: "192.168.1.20", subnetBroadcasts: subnet) == nil)
    }

    @Test func discoveryFilterIsPerProtocolAndPerKind() {
        var filter = DiscoveryFilter()
        let mdns = IncomingEvent(srcIP: "10.0.0.2", srcPort: 5353, dstIP: "224.0.0.251", dstPort: 5353,
                                 proto: .udp, action: .attempt, severity: .info, source: .packetCapture)
        #expect(filter.ignores(mdns, subnetBroadcasts: []))
        filter.udpMulticast = false
        #expect(!filter.ignores(mdns, subnetBroadcasts: []))
        let tcpMulticast = IncomingEvent(srcIP: "10.0.0.2", srcPort: 1, dstIP: "224.0.0.1", dstPort: 80,
                                         proto: .tcp, action: .attempt, severity: .info, source: .packetCapture)
        #expect(filter.ignores(tcpMulticast, subnetBroadcasts: []))
    }

    @Test func serviceNamesForWellKnownPorts() {
        #expect(ServiceNames.name(for: 22) == "SSH")
        #expect(ServiceNames.name(for: 443) != nil)
        #expect(ServiceNames.name(for: 0) == nil)
    }
}

@Suite("ICMP kinds")
struct ICMPKindTests {

    @Test func everyTypeClassifiesAndRoundTripsThroughItsDetail() {
        for v6 in [false, true] {
            for type in 0...255 {
                let detail = ICMPKind.detail(type: UInt8(type), v6: v6)
                #expect(ICMPKind.of(detail: detail) == ICMPKind.classify(type: UInt8(type), v6: v6), "\(v6 ? "v6" : "v4") \(type)")
            }
        }
    }

    @Test func requestsExpectAnAnswerAndAreOnByDefault() {
        for kind in ICMPKind.allCases {
            #expect(kind.defaultEnabled == kind.expectsReply)
        }
        #expect(ICMPKind.defaultEnabledSet.contains(.echoRequest))
        #expect(!ICMPKind.defaultEnabledSet.contains(.destinationUnreachable))
    }

    @Test func everyKindHasATitleAndSummary() {
        for kind in ICMPKind.allCases {
            #expect(!kind.title.isEmpty && !kind.summary.isEmpty && !kind.typeNumbers.isEmpty)
        }
    }
}

@Suite("Configuration")
struct ConfigurationTests {

    @Test func emptyJSONDecodesToDefaults() throws {
        let config = try JSONDecoder().decode(MonitorConfiguration.self, from: Data("{}".utf8))
        #expect(config == MonitorConfiguration())
        #expect(config.captureSelection == .automatic)
    }

    @Test func roundTripKeepsEveryChoice() throws {
        var config = MonitorConfiguration()
        config.captureSelection = CaptureSelection(mode: .selected, names: ["en0", "en5"])
        config.ignoredIPs = ["10.0.0.*"]
        config.floodThreshold = 99
        config.icmpKinds = [.echoRequest]
        config.discoveryFilter.udpBroadcast = false
        let back = try JSONDecoder().decode(MonitorConfiguration.self, from: JSONEncoder().encode(config))
        #expect(back == config)
    }

    @Test func configurationSavedBeforeInterfacesExistedStillLoads() throws {
        let old = #"{"floodThreshold": 7, "portScanThreshold": 3}"#
        let config = try JSONDecoder().decode(MonitorConfiguration.self, from: Data(old.utf8))
        #expect(config.floodThreshold == 7 && config.portScanThreshold == 3)
        #expect(config.captureSelection.mode == .automatic)
    }
}

@Suite("Event store")
struct EventStoreTests {

    private func tempStore() throws -> (EventStore, URL) {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("ps-test-\(UUID().uuidString).sqlite")
        return (try EventStore(url: url), url)
    }

    private func event(_ n: Int, interface: String? = "en0") -> IncomingEvent {
        IncomingEvent(timestamp: Date(timeIntervalSince1970: 1_700_000_000 + Double(n)),
                      srcIP: "203.0.113.\(n)", srcPort: 40000 + n, dstIP: "10.0.0.5", dstPort: 22,
                      proto: .tcp, action: .rejected, severity: .warning, source: .packetCapture,
                      detail: "Scan probe: FIN", service: "SSH", hostname: "h\(n)", processName: "sshd", pid: 412,
                      user: "root", ipCategory: "Public", tcpFlags: "FIN", interface: interface)
    }

    @Test func insertedEventsComeBackNewestFirstWithEveryField() async throws {
        let (store, url) = try tempStore()
        defer { try? FileManager.default.removeItem(at: url) }
        for n in 1...3 { try await store.insert(event(n)) }
        let rows = try await store.recent(limit: 10)
        #expect(rows.map(\.srcIP) == ["203.0.113.3", "203.0.113.2", "203.0.113.1"])
        let first = rows[0]
        #expect(first.interface == "en0" && first.tcpFlags == "FIN" && first.action == .rejected)
        #expect(first.processName == "sshd" && first.pid == 412 && first.service == "SSH" && first.ipCategory == "Public")
    }

    @Test func limitCountAndDeleteAll() async throws {
        let (store, url) = try tempStore()
        defer { try? FileManager.default.removeItem(at: url) }
        for n in 1...5 { try await store.insert(event(n)) }
        #expect(try await store.recent(limit: 2).count == 2)
        #expect(try await store.count() == 5)
        try await store.deleteAll()
        #expect(try await store.count() == 0)
    }

    @Test func eventWithoutInterfaceKeepsItNil() async throws {
        let (store, url) = try tempStore()
        defer { try? FileManager.default.removeItem(at: url) }
        try await store.insert(event(1, interface: nil))
        #expect(try await store.recent(limit: 1).first?.interface == nil)
    }
}
