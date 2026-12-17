import Testing
import Foundation
@testable import PortSentryCore

@Suite("UDP outcome")
struct UDPStateTests {

    private let me: [UInt8] = [192, 168, 1, 20], peer: [UInt8] = [192, 168, 1, 55]
    private var parser: PacketParser { PacketParser(localIPs: ["192.168.1.20"]) }

    private func eth() -> [UInt8] { [UInt8](repeating: 0, count: 12) + [0x08, 0x00] }

    private func ip(proto: UInt8, src: [UInt8], dst: [UInt8], extra: Int = 0) -> [UInt8] {
        var h = [UInt8](repeating: 0, count: 20)
        h[0] = 0x45; h[9] = proto
        h[12...15] = src[0...3]; h[16...19] = dst[0...3]
        _ = extra
        return h
    }

    private func udp(_ s: UInt16, _ d: UInt16) -> [UInt8] {
        var u = [UInt8](repeating: 0, count: 8)
        u[0] = UInt8(s >> 8); u[1] = UInt8(s & 0xFF); u[2] = UInt8(d >> 8); u[3] = UInt8(d & 0xFF)
        return u
    }

    private func inboundUDP(dst: UInt16 = 5000, src: UInt16 = 40000,
                            to: [UInt8]? = nil) -> IncomingEvent? {
        let pkt = eth() + ip(proto: 17, src: peer, dst: to ?? me) + udp(src, dst)
        return parser.parse(bytes: pkt, link: .ethernet)
    }

    @Test("Inbound UDP to a normal port is reported with the UDP protocol")
    func inboundReported() throws {
        let e = try #require(inboundUDP())
        #expect(e.proto == .udp && e.dstPort == 5000 && e.srcPort == 40000)
    }

    @Test("The parser still reports multicast/broadcast datagrams: the app decides")
    func parserLeavesFilteringToTheApp() {
        #expect(inboundUDP(dst: 5353, to: [224, 0, 0, 251]) != nil)
        #expect(inboundUDP(dst: 137, to: [255, 255, 255, 255]) != nil)
    }

    @Test("Multicast, limited broadcast and the subnet broadcast count as discovery traffic")
    func trafficScope() {
        #expect(TrafficScope.isBroadcastOrMulticast("224.0.0.251"))
        #expect(TrafficScope.isBroadcastOrMulticast("239.255.255.250"))
        #expect(TrafficScope.isBroadcastOrMulticast("255.255.255.255"))
        #expect(TrafficScope.isBroadcastOrMulticast("ff02::fb"))
        #expect(TrafficScope.isBroadcastOrMulticast("192.168.1.255", subnetBroadcasts: ["192.168.1.255"]))
        #expect(!TrafficScope.isBroadcastOrMulticast("192.168.1.20", subnetBroadcasts: ["192.168.1.255"]))
        #expect(!TrafficScope.isBroadcastOrMulticast("2001:db8::1"))
        #expect(!TrafficScope.isBroadcastOrMulticast("10.4.200.149", subnetBroadcasts: []))
    }

    @Test("Broadcast and multicast are told apart")
    func kinds() {
        #expect(TrafficScope.kind(of: "224.0.0.251") == .multicast)
        #expect(TrafficScope.kind(of: "ff02::fb") == .multicast)
        #expect(TrafficScope.kind(of: "255.255.255.255") == .broadcast)
        #expect(TrafficScope.kind(of: "10.4.200.255", subnetBroadcasts: ["10.4.200.255"]) == .broadcast)
        #expect(TrafficScope.kind(of: "10.4.200.7", subnetBroadcasts: ["10.4.200.255"]) == nil)
    }

    @Test("Each protocol and kind can be switched independently")
    func perProtocolFilter() throws {
        var f = DiscoveryFilter()
        #expect(f.ignores(proto: .udp, kind: .multicast))
        f.udpMulticast = false
        #expect(!f.ignores(proto: .udp, kind: .multicast))
        #expect(f.ignores(proto: .udp, kind: .broadcast))
        #expect(f.ignores(proto: .tcp, kind: .multicast))
        #expect(f.ignores(proto: .icmp, kind: .broadcast))

        // An event is judged on its own protocol and destination.
        let subnet: Set<String> = ["192.168.1.255"]
        let mdns = try #require(inboundUDP(dst: 5353, to: [224, 0, 0, 251]))
        let netbios = try #require(inboundUDP(dst: 137, to: [192, 168, 1, 255]))
        #expect(!f.ignores(mdns, subnetBroadcasts: subnet))      // UDP multicast now allowed
        #expect(f.ignores(netbios, subnetBroadcasts: subnet))    // UDP broadcast still ignored
        #expect(!f.ignores(try #require(inboundUDP()), subnetBroadcasts: subnet))  // unicast
    }

    @Test("Defaults are all on, and old saved settings load with them on")
    func settingDefault() throws {
        let d = DiscoveryFilter()
        #expect(d.tcpBroadcast && d.tcpMulticast && d.udpBroadcast && d.udpMulticast
                && d.icmpBroadcast && d.icmpMulticast)
        let old = try JSONDecoder().decode(MonitorConfiguration.self, from: Data("{}".utf8))
        #expect(old.discoveryFilter == DiscoveryFilter())
        var cfg = MonitorConfiguration(); cfg.discoveryFilter.icmpMulticast = false
        let round = try JSONDecoder().decode(MonitorConfiguration.self, from: JSONEncoder().encode(cfg))
        #expect(!round.discoveryFilter.icmpMulticast && round.discoveryFilter.udpMulticast)
    }

    @Test("A datagram we send is read as UDPSent")
    func parsesSent() {
        let pkt = eth() + ip(proto: 17, src: me, dst: peer) + udp(5000, 40000)
        #expect(parser.parseUDPSent(bytes: pkt, link: .ethernet)
                == UDPSent(localPort: 5000, remoteIP: "192.168.1.55", remotePort: 40000))
    }

    @Test("ICMP port unreachable we send is a Rejected answer for the original datagram")
    func portUnreachable() throws {
        // ICMP type 3 code 3 + 4 unused bytes, then the original IP header + UDP header.
        let inner = ip(proto: 17, src: peer, dst: me) + udp(40000, 5000)
        let icmp: [UInt8] = [3, 3, 0, 0, 0, 0, 0, 0] + inner
        let pkt = eth() + ip(proto: 1, src: me, dst: peer) + icmp
        let r = try #require(parser.parseResponse(bytes: pkt, link: .ethernet))
        #expect(r == PacketResponse(proto: .udp, remoteIP: "192.168.1.55",
                                    remotePort: 40000, localPort: 5000, kind: .rejected))
    }

    @Test("Other ICMP we send (time exceeded) is not an answer")
    func otherICMPIgnored() {
        let pkt = eth() + ip(proto: 1, src: me, dst: peer) + [11, 0, 0, 0, 0, 0, 0, 0]
        #expect(parser.parseResponse(bytes: pkt, link: .ethernet) == nil)
    }

    @Test("Our reply settles the datagram as Accepted; the stream is then absorbed")
    func accepted() throws {
        let tracker = HandshakeTracker()
        let t0 = Date()
        let e = try #require(inboundUDP())
        #expect(tracker.track(e, now: t0))
        let reply = PacketResponse(proto: .udp, remoteIP: "192.168.1.55", remotePort: 40000,
                                   localPort: 5000, kind: .accepted)
        #expect(tracker.resolve(reply, now: t0)?.action == .accepted)
        // More datagrams of the same stream inside the quiet period add no rows.
        #expect(!tracker.track(try #require(inboundUDP()), now: t0.addingTimeInterval(5)))
        #expect(tracker.track(try #require(inboundUDP()), now: t0.addingTimeInterval(31)))
    }

    @Test("Silence for 2 s is No response (UDP waits longer than TCP)")
    func unanswered() throws {
        let tracker = HandshakeTracker()
        let t0 = Date()
        tracker.track(try #require(inboundUDP()), now: t0)
        #expect(tracker.expire(now: t0.addingTimeInterval(1.6)).isEmpty)
        #expect(tracker.expire(now: t0.addingTimeInterval(2.1)).first?.action == .unanswered)
    }

    @Test("TCP and UDP to the same ports do not settle each other")
    func protocolsDoNotMix() throws {
        let tracker = HandshakeTracker()
        tracker.track(try #require(inboundUDP()))
        let tcpAnswer = PacketResponse(proto: .tcp, remoteIP: "192.168.1.55", remotePort: 40000,
                                       localPort: 5000, kind: .accepted)
        #expect(tracker.resolve(tcpAnswer) == nil)
    }

    @Test("A reply to our own datagram is recognised through the flow table")
    func flowTable() throws {
        let flows = UDPFlowTable()
        flows.noteSent(UDPSent(localPort: 5000, remoteIP: "192.168.1.55", remotePort: 40000))
        #expect(flows.isReply(try #require(inboundUDP())))
        #expect(!flows.isReply(try #require(inboundUDP(src: 40001))))
        let later = Date().addingTimeInterval(61)
        #expect(!flows.isReply(try #require(inboundUDP()), now: later))
    }
}
