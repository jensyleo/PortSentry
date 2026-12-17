import Testing
import Foundation
@testable import PortSentryCore

@Suite("PacketParser")
struct PacketParserTests {

    /// Parser that reports all protocols — used to keep UDP/ICMP parsing tested
    /// even though phase 1 (the default parser) is TCP-only.
    private let full = PacketParser(reportedProtocols: PacketParser.allProtocols)

    // 14-byte Ethernet header with the given ethertype.
    private func ethernet(etherType: [UInt8]) -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: 12)      // MAC dst + src
        bytes.append(contentsOf: etherType)
        return bytes
    }

    // 20-byte IPv4 header (IHL=5) with the given protocol, src and dst.
    private func ipv4(proto: UInt8, src: [UInt8], dst: [UInt8]) -> [UInt8] {
        var h = [UInt8](repeating: 0, count: 20)
        h[0] = 0x45                 // version 4, IHL 5
        h[9] = proto                // protocol
        h[12] = src[0]; h[13] = src[1]; h[14] = src[2]; h[15] = src[3]
        h[16] = dst[0]; h[17] = dst[1]; h[18] = dst[2]; h[19] = dst[3]
        return h
    }

    // Minimal TCP header (20 bytes) with ports and flags.
    private func tcp(srcPort: UInt16, dstPort: UInt16, flags: UInt8) -> [UInt8] {
        var t = [UInt8](repeating: 0, count: 20)
        t[0] = UInt8(srcPort >> 8); t[1] = UInt8(srcPort & 0xFF)
        t[2] = UInt8(dstPort >> 8); t[3] = UInt8(dstPort & 0xFF)
        t[12] = 0x50                // data offset 5
        t[13] = flags               // flags
        return t
    }

    private func udp(srcPort: UInt16, dstPort: UInt16) -> [UInt8] {
        var u = [UInt8](repeating: 0, count: 8)
        u[0] = UInt8(srcPort >> 8); u[1] = UInt8(srcPort & 0xFF)
        u[2] = UInt8(dstPort >> 8); u[3] = UInt8(dstPort & 0xFF)
        return u
    }

    private let synFlag: UInt8 = 0x02
    private let ackFlag: UInt8 = 0x10

    // MARK: - TCP (phase 1, default parser)

    @Test("Inbound TCP SYN produces an event with the 7 fields")
    func tcpSynParsed() {
        let parser = PacketParser(localIPs: ["192.168.1.20"])
        let pkt = ethernet(etherType: [0x08, 0x00])
            + ipv4(proto: 6, src: [192, 168, 1, 55], dst: [192, 168, 1, 20])
            + tcp(srcPort: 53422, dstPort: 22, flags: synFlag)

        let e = try! #require(parser.parse(bytes: pkt, link: .ethernet))
        #expect(e.srcIP == "192.168.1.55")
        #expect(e.srcPort == 53422)
        #expect(e.dstIP == "192.168.1.20")
        #expect(e.dstPort == 22)
        #expect(e.proto == .tcp)
        #expect(e.action == .attempt)
    }

    @Test("TCP SYN-ACK (reply to an outbound connection) is ignored")
    func tcpSynAckIgnored() {
        let pkt = ethernet(etherType: [0x08, 0x00])
            + ipv4(proto: 6, src: [1, 1, 1, 1], dst: [192, 168, 1, 20])
            + tcp(srcPort: 443, dstPort: 55000, flags: synFlag | ackFlag)
        #expect(PacketParser().parse(bytes: pkt, link: .ethernet) == nil)
    }

    @Test("TCP with ACK only (session data) is ignored")
    func tcpAckIgnored() {
        let pkt = ethernet(etherType: [0x08, 0x00])
            + ipv4(proto: 6, src: [8, 8, 8, 8], dst: [192, 168, 1, 20])
            + tcp(srcPort: 443, dstPort: 55000, flags: ackFlag)
        #expect(PacketParser().parse(bytes: pkt, link: .ethernet) == nil)
    }

    @Test("Traffic originated from a local IP is dropped")
    func localSourceDropped() {
        let parser = PacketParser(localIPs: ["192.168.1.20"])
        let pkt = ethernet(etherType: [0x08, 0x00])
            + ipv4(proto: 6, src: [192, 168, 1, 20], dst: [1, 1, 1, 1])
            + tcp(srcPort: 40000, dstPort: 443, flags: synFlag)
        #expect(parser.parse(bytes: pkt, link: .ethernet) == nil)
    }

    @Test("Loopback is dropped")
    func loopbackDropped() {
        let pkt = ethernet(etherType: [0x08, 0x00])
            + ipv4(proto: 6, src: [127, 0, 0, 1], dst: [127, 0, 0, 1])
            + tcp(srcPort: 40000, dstPort: 8080, flags: synFlag)
        #expect(PacketParser().parse(bytes: pkt, link: .ethernet) == nil)
    }

    @Test("NULL link (loopback DLT_NULL) is parsed too")
    func nullLinkParsed() {
        let family: [UInt8] = [UInt8(AF_INET), 0, 0, 0]
        let pkt = family
            + ipv4(proto: 6, src: [45, 33, 22, 11], dst: [10, 0, 0, 1])
            + tcp(srcPort: 4444, dstPort: 3389, flags: synFlag)
        let e = try! #require(PacketParser().parse(bytes: pkt, link: .null))
        #expect(e.srcIP == "45.33.22.11")
        #expect(e.dstPort == 3389)
    }

    @Test("ARP packet (non-IP) is ignored")
    func arpIgnored() {
        let pkt = ethernet(etherType: [0x08, 0x06]) + [UInt8](repeating: 0, count: 28)
        #expect(PacketParser().parse(bytes: pkt, link: .ethernet) == nil)
    }

    @Test("Default parser reports TCP, UDP and ICMP")
    func defaultParserReportsAll() {
        let udpPkt = ethernet(etherType: [0x08, 0x00])
            + ipv4(proto: 17, src: [10, 0, 0, 3], dst: [10, 0, 0, 1])
            + udp(srcPort: 12345, dstPort: 53)
        let icmpPkt = ethernet(etherType: [0x08, 0x00])
            + ipv4(proto: 1, src: [203, 0, 113, 7], dst: [10, 0, 0, 1]) + [8, 0, 0, 0]
        #expect(PacketParser().parse(bytes: udpPkt, link: .ethernet) != nil)
        #expect(PacketParser().parse(bytes: icmpPkt, link: .ethernet) != nil)
        // A TCP-only parser (the old phase 1) still drops both.
        #expect(PacketParser(reportedProtocols: [6]).parse(bytes: udpPkt, link: .ethernet) == nil)
        #expect(PacketParser(reportedProtocols: [6]).parse(bytes: icmpPkt, link: .ethernet) == nil)
        #expect(full.parse(bytes: udpPkt, link: .ethernet) != nil)
        #expect(full.parse(bytes: icmpPkt, link: .ethernet) != nil)
    }

    // MARK: - UDP / ICMP (parked; tested via the all-protocols parser)

    @Test("Inbound UDP to a service port produces an event")
    func udpParsed() {
        let pkt = ethernet(etherType: [0x08, 0x00])
            + ipv4(proto: 17, src: [10, 0, 0, 3], dst: [10, 0, 0, 1])
            + udp(srcPort: 12345, dstPort: 53)
        let e = try! #require(full.parse(bytes: pkt, link: .ethernet))
        #expect(e.proto == .udp)
        #expect(e.dstPort == 53)
        #expect(e.srcPort == 12345)
    }

    @Test("UDP reply (ephemeral dst port) is dropped")
    func udpReplyDropped() {
        let pkt = ethernet(etherType: [0x08, 0x00])
            + ipv4(proto: 17, src: [192, 168, 40, 1], dst: [192, 168, 40, 19])
            + udp(srcPort: 53, dstPort: 60534)
        #expect(full.parse(bytes: pkt, link: .ethernet) == nil)
    }

    @Test("UDP reply from a service source to a non-ephemeral local port is dropped")
    func udpReplyLowLocalPortDropped() {
        let pkt = ethernet(etherType: [0x08, 0x00])
            + ipv4(proto: 17, src: [192, 168, 40, 1], dst: [192, 168, 40, 19])
            + udp(srcPort: 53, dstPort: 20105)
        #expect(full.parse(bytes: pkt, link: .ethernet) == nil)
    }

    @Test("UDP to a service/registered dst port is kept")
    func udpServiceKept() {
        let pkt = ethernet(etherType: [0x08, 0x00])
            + ipv4(proto: 17, src: [192, 168, 40, 10], dst: [10, 0, 0, 1])
            + udp(srcPort: 5353, dstPort: 5353)   // unicast mDNS to this host (multicast is dropped, see UDPStateTests)
        #expect(full.parse(bytes: pkt, link: .ethernet) != nil)
    }

    @Test("ICMP echo reply (response to our ping) is dropped")
    func icmpEchoReplyDropped() {
        let pkt = ethernet(etherType: [0x08, 0x00])
            + ipv4(proto: 1, src: [8, 8, 8, 8], dst: [10, 0, 0, 1]) + [0, 0, 0, 0]  // type 0
        #expect(full.parse(bytes: pkt, link: .ethernet) == nil)
    }

    @Test("Inbound ICMP echo request (ping) produces an event")
    func icmpEchoParsed() {
        let pkt = ethernet(etherType: [0x08, 0x00])
            + ipv4(proto: 1, src: [203, 0, 113, 7], dst: [10, 0, 0, 1]) + [8, 0, 0, 0]  // type 8
        let e = try! #require(full.parse(bytes: pkt, link: .ethernet))
        #expect(e.proto == .icmp)
        #expect(e.srcIP == "203.0.113.7")
        #expect(e.detail?.contains("echo request") == true)
    }

    @Test("Inbound ICMPv6 produces an event")
    func icmpv6Parsed() {
        var ip6 = [UInt8](repeating: 0, count: 40)
        ip6[0] = 0x60          // version 6
        ip6[6] = 58            // next header = ICMPv6
        ip6[8]  = 0x20; ip6[9]  = 0x01
        ip6[24] = 0xfe; ip6[25] = 0x80
        let pkt = ethernet(etherType: [0x86, 0xDD]) + ip6 + [128, 0, 0, 0]  // echo request
        let e = try! #require(full.parse(bytes: pkt, link: .ethernet))
        #expect(e.proto == .icmp)
        #expect(e.detail?.contains("ICMPv6") == true)
    }
}

// MARK: - TCP flags and scan probes

@Suite("TCP flags")
struct TCPFlagTests {
    private func packet(flags: UInt8, srcPort: UInt16 = 40000, dstPort: UInt16 = 22) -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: 12) + [0x08, 0x00]
        var ip = [UInt8](repeating: 0, count: 20)
        ip[0] = 0x45; ip[9] = 6
        ip[12] = 203; ip[13] = 0; ip[14] = 113; ip[15] = 9
        ip[16] = 192; ip[17] = 168; ip[18] = 1; ip[19] = 20
        var t = [UInt8](repeating: 0, count: 20)
        t[0] = UInt8(srcPort >> 8); t[1] = UInt8(srcPort & 0xFF)
        t[2] = UInt8(dstPort >> 8); t[3] = UInt8(dstPort & 0xFF)
        t[12] = 0x50; t[13] = flags
        bytes += ip; bytes += t
        return bytes
    }

    private let parser = PacketParser(localIPs: ["192.168.1.20"])

    @Test("Flag names for common combinations")
    func names() {
        #expect(PacketParser.flagNames(0x02) == "SYN")
        #expect(PacketParser.flagNames(0x12) == "SYN+ACK")
        #expect(PacketParser.flagNames(0x10) == "ACK")
        #expect(PacketParser.flagNames(0x29) == "FIN+PSH+URG")
        #expect(PacketParser.flagNames(0x00) == "NONE")
        #expect(PacketParser.flagNames(0x04) == "RST")
    }

    @Test("A plain SYN is reported with flags SYN and no probe detail")
    func synReported() throws {
        let e = try #require(parser.parse(bytes: packet(flags: 0x02), link: .ethernet))
        #expect(e.tcpFlags == "SYN")
        #expect(e.detail == nil)
        #expect(e.severity == .info)
    }

    @Test("SYN with ECN flags (ECE|CWR) is still a normal attempt")
    func synWithECN() throws {
        let e = try #require(parser.parse(bytes: packet(flags: 0xC2), link: .ethernet))
        #expect(e.tcpFlags == "SYN+ECE+CWR")
        #expect(e.detail == nil)
    }

    @Test("Replies and mid-connection packets are not reported")
    func notReported() {
        for flags: UInt8 in [0x12, 0x10, 0x18, 0x11, 0x04, 0x14] {   // SYN+ACK, ACK, PSH+ACK, FIN+ACK, RST, RST+ACK
            #expect(parser.parse(bytes: packet(flags: flags), link: .ethernet) == nil)
        }
    }

    @Test("Impossible flag combinations are reported as scan probes (warning)")
    func probes() throws {
        let cases: [(UInt8, String)] = [
            (0x00, "NULL"), (0x29, "XMAS"), (0x01, "FIN scan"), (0x03, "SYN+FIN"), (0x06, "SYN+RST")
        ]
        for (flags, label) in cases {
            let e = try #require(parser.parse(bytes: packet(flags: flags), link: .ethernet), "flags \(flags)")
            #expect(e.severity == .warning)
            #expect(e.detail?.contains(label) == true, "flags \(flags): \(e.detail ?? "nil")")
        }
    }

    @Test("Diagnostic mode reports every TCP packet with its flags")
    func reportAll() throws {
        let all = PacketParser(localIPs: ["192.168.1.20"], reportAllTCP: true)
        let synAck = try #require(all.parse(bytes: packet(flags: 0x12), link: .ethernet))
        #expect(synAck.tcpFlags == "SYN+ACK")
        let ack = try #require(all.parse(bytes: packet(flags: 0x10), link: .ethernet))
        #expect(ack.tcpFlags == "ACK")
    }

    @Test("Scanning 20 consecutive ports yields one event per port, destination ports in order")
    func portSweep() throws {
        var ports: [Int] = []
        for port in 20...39 {
            let e = try #require(parser.parse(bytes: packet(flags: 0x02, dstPort: UInt16(port)), link: .ethernet))
            ports.append(e.dstPort)
        }
        #expect(ports == Array(20...39))
    }

    @Test("Repeated attempts to one port are all reported by the parser")
    func insistentAttempts() throws {
        let events = try (0..<10).map { _ in
            try #require(parser.parse(bytes: packet(flags: 0x02, dstPort: 22), link: .ethernet))
        }
        #expect(events.count == 10)
        #expect(Set(events.map(\.dstPort)) == [22])
    }

    @Test("Other well-known ports map to the right destination")
    func otherPorts() throws {
        for port in [21, 23, 25, 80, 443, 445, 3306, 3389, 5900, 8080] {
            let e = try #require(parser.parse(bytes: packet(flags: 0x02, dstPort: UInt16(port)), link: .ethernet))
            #expect(e.dstPort == port)
            #expect(e.srcPort == 40000)
        }
    }
}
