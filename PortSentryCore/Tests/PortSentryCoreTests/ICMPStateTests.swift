import Testing
import Foundation
@testable import PortSentryCore

@Suite("ICMP outcome")
struct ICMPStateTests {

    private let me: [UInt8] = [192, 168, 1, 20], peer: [UInt8] = [192, 168, 1, 55]
    private var parser: PacketParser { PacketParser(localIPs: ["192.168.1.20"]) }

    private func eth() -> [UInt8] { [UInt8](repeating: 0, count: 12) + [0x08, 0x00] }
    private func ip(src: [UInt8], dst: [UInt8]) -> [UInt8] {
        var h = [UInt8](repeating: 0, count: 20)
        h[0] = 0x45; h[9] = 1
        h[12...15] = src[0...3]; h[16...19] = dst[0...3]
        return h
    }
    private func icmp(_ type: UInt8, from: [UInt8], to: [UInt8]) -> [UInt8] {
        eth() + ip(src: from, dst: to) + [type, 0, 0, 0, 0, 1, 0, 1]
    }
    private func inbound(_ type: UInt8) -> IncomingEvent? {
        parser.parse(bytes: icmp(type, from: peer, to: me), link: .ethernet)
    }

    @Test("Every ICMP message is reported with a kind, so the app can filter by kind")
    func kindsFromPackets() throws {
        let expected: [(UInt8, ICMPKind)] = [
            (8, .echoRequest), (0, .echoReply), (13, .timestampRequest), (15, .informationRequest),
            (17, .addressMaskRequest), (3, .destinationUnreachable), (11, .timeExceeded),
            (5, .redirect), (9, .routerDiscovery), (10, .routerDiscovery), (30, .other)
        ]
        for (type, kind) in expected {
            let e = try #require(inbound(type), "type \(type)")
            #expect(ICMPKind.of(detail: e.detail) == kind, "type \(type)")
        }
        #expect(inbound(8)?.detail == "ICMP echo request (ping)")
    }

    @Test("IPv6 messages map to the same kinds")
    func ipv6Kinds() throws {
        func v6(_ type: UInt8) -> IncomingEvent? {
            var h = [UInt8](repeating: 0, count: 40)
            h[0] = 0x60; h[6] = 58; h[8] = 0x20; h[9] = 0x01; h[24] = 0xfe; h[25] = 0x80
            let pkt = [UInt8](repeating: 0, count: 12) + [0x86, 0xDD] + h + [type, 0, 0, 0, 0, 1, 0, 1]
            return PacketParser().parse(bytes: pkt, link: .ethernet)
        }
        let expected: [(UInt8, ICMPKind)] = [
            (128, .echoRequest), (129, .echoReply), (1, .destinationUnreachable), (3, .timeExceeded),
            (133, .routerDiscovery), (134, .routerDiscovery), (135, .neighborDiscovery),
            (136, .neighborDiscovery), (137, .redirect), (2, .other)
        ]
        for (type, kind) in expected {
            let e = try #require(v6(type), "type \(type)")
            #expect(ICMPKind.of(detail: e.detail) == kind, "type \(type)")
        }
        #expect(v6(128)?.detail?.contains("ICMPv6") == true)
    }

    @Test("The type number can be read back from the detail text")
    func typeNumbers() {
        #expect(ICMPKind.typeNumber(of: ICMPKind.detail(type: 8, v6: false)) == 8)
        #expect(ICMPKind.typeNumber(of: ICMPKind.detail(type: 128, v6: true)) == 128)
        #expect(ICMPKind.typeNumber(of: ICMPKind.detail(type: 4, v6: false)) == 4)   // "ICMP type 4"
        #expect(ICMPKind.typeNumber(of: nil) == nil)
        #expect(ICMPKind.typeNumber(of: "No response") == nil)
    }

    @Test("Only requests wait for an answer; defaults enable exactly those")
    func defaults() {
        let waiting = Set(ICMPKind.allCases.filter(\.expectsReply))
        #expect(waiting == [.echoRequest, .timestampRequest, .informationRequest, .addressMaskRequest])
        #expect(ICMPKind.defaultEnabledSet == waiting)
        #expect(ICMPKind.of(detail: nil) == .other)
        #expect(ICMPKind.of(detail: "something else") == .other)
    }

    @Test("Saved settings without the ICMP list load with the defaults; a choice round-trips")
    func configRoundTrip() throws {
        let old = try JSONDecoder().decode(MonitorConfiguration.self, from: Data("{}".utf8))
        #expect(old.icmpKinds == ICMPKind.defaultEnabledSet)
        var cfg = MonitorConfiguration(); cfg.icmpKinds = [.redirect, .echoRequest]
        let back = try JSONDecoder().decode(MonitorConfiguration.self, from: JSONEncoder().encode(cfg))
        #expect(back.icmpKinds == [.redirect, .echoRequest])
    }

    @Test("The echo reply we send is an Accepted answer for that host")
    func echoReply() throws {
        let r = try #require(parser.parseResponse(bytes: icmp(0, from: me, to: peer), link: .ethernet))
        #expect(r == PacketResponse(proto: .icmp, remoteIP: "192.168.1.55", remotePort: 0,
                                    localPort: 0, kind: .accepted))
        // An echo request from us (our own ping) is not an answer.
        #expect(parser.parseResponse(bytes: icmp(8, from: me, to: peer), link: .ethernet) == nil)
    }

    @Test("Ping then echo reply settles Accepted; no reply becomes No response and keeps the type")
    func lifecycle() throws {
        let tracker = HandshakeTracker()
        let t0 = Date()
        let ping = try #require(inbound(8))
        #expect(tracker.track(ping, now: t0))
        let reply = try #require(parser.parseResponse(bytes: icmp(0, from: me, to: peer), link: .ethernet))
        let done = try #require(tracker.resolve(reply, now: t0))
        #expect(done.action == .accepted)
        #expect(done.detail == "ICMP echo request (ping)")

        tracker.track(try #require(inbound(8)), now: t0.addingTimeInterval(40))
        let late = tracker.expire(now: t0.addingTimeInterval(42.5))
        #expect(late.first?.action == .unanswered)
        #expect(late.first?.detail == "ICMP echo request (ping)")
    }
}
