import Testing
import Foundation
@testable import PortSentryCore

@Suite("Handshake outcome")
struct HandshakeTests {

    private let me = "192.168.1.20", peer = "192.168.1.55"
    private var parser: PacketParser { PacketParser(localIPs: [me]) }

    private func packet(src: [UInt8], dst: [UInt8], srcPort: UInt16, dstPort: UInt16,
                        flags: UInt8) -> [UInt8] {
        var eth = [UInt8](repeating: 0, count: 12) + [0x08, 0x00]
        var ip = [UInt8](repeating: 0, count: 20)
        ip[0] = 0x45; ip[9] = 6
        ip[12...15] = src[0...3]; ip[16...19] = dst[0...3]
        var t = [UInt8](repeating: 0, count: 20)
        t[0] = UInt8(srcPort >> 8); t[1] = UInt8(srcPort & 0xFF)
        t[2] = UInt8(dstPort >> 8); t[3] = UInt8(dstPort & 0xFF)
        t[12] = 0x50; t[13] = flags
        eth.append(contentsOf: ip); eth.append(contentsOf: t)
        return eth
    }

    private func answer(flags: UInt8, localPort: UInt16 = 22, remotePort: UInt16 = 53422) -> [UInt8] {
        packet(src: [192, 168, 1, 20], dst: [192, 168, 1, 55],
               srcPort: localPort, dstPort: remotePort, flags: flags)
    }

    private func syn(dstPort: UInt16 = 22, srcPort: UInt16 = 53422) -> IncomingEvent {
        let pkt = packet(src: [192, 168, 1, 55], dst: [192, 168, 1, 20],
                         srcPort: srcPort, dstPort: dstPort, flags: 0x02)
        return parser.parse(bytes: pkt, link: .ethernet)!
    }

    @Test("Our SYN+ACK is read as accepted, RST and RST+ACK as rejected")
    func parsesAnswers() {
        let ok = parser.parseResponse(bytes: answer(flags: 0x12), link: .ethernet)
        #expect(ok == PacketResponse(remoteIP: peer, remotePort: 53422, localPort: 22, kind: .accepted))
        #expect(parser.parseResponse(bytes: answer(flags: 0x04), link: .ethernet)?.kind == .rejected)
        #expect(parser.parseResponse(bytes: answer(flags: 0x14), link: .ethernet)?.kind == .rejected)
    }

    @Test("Plain data/ACK from this machine, and packets from others, are not answers")
    func ignoresOthers() {
        #expect(parser.parseResponse(bytes: answer(flags: 0x10), link: .ethernet) == nil)
        let inbound = packet(src: [192, 168, 1, 55], dst: [192, 168, 1, 20],
                             srcPort: 53422, dstPort: 22, flags: 0x12)
        #expect(parser.parseResponse(bytes: inbound, link: .ethernet) == nil)
    }

    @Test("SYN then SYN+ACK settles as Accepted, keeping the same event id")
    func accepted() throws {
        let tracker = HandshakeTracker()
        let e = syn()
        #expect(tracker.track(e))
        let r = try #require(parser.parseResponse(bytes: answer(flags: 0x12), link: .ethernet))
        let done = try #require(tracker.resolve(r))
        #expect(done.action == .accepted)
        #expect(done.id == e.id)
        #expect(tracker.pendingCount == 0)
    }

    @Test("SYN then RST settles as Rejected")
    func rejected() throws {
        let tracker = HandshakeTracker()
        tracker.track(syn(dstPort: 9999))
        let r = try #require(parser.parseResponse(
            bytes: answer(flags: 0x14, localPort: 9999), link: .ethernet))
        #expect(tracker.resolve(r)?.action == .rejected)
    }

    @Test("An answer for a different port or source port does not match")
    func noCrossMatch() throws {
        let tracker = HandshakeTracker()
        tracker.track(syn())
        let other = try #require(parser.parseResponse(
            bytes: answer(flags: 0x12, localPort: 80), link: .ethernet))
        #expect(tracker.resolve(other) == nil)
        #expect(tracker.pendingCount == 1)
    }

    @Test("No answer within the timeout becomes No response; SYN retransmits collapse")
    func unanswered() {
        let tracker = HandshakeTracker(timeout: 1.5)
        let t0 = Date()
        #expect(tracker.track(syn(), now: t0))
        #expect(!tracker.track(syn(), now: t0.addingTimeInterval(1)))   // retransmit
        #expect(tracker.expire(now: t0.addingTimeInterval(1.0)).isEmpty)
        let out = tracker.expire(now: t0.addingTimeInterval(1.6))
        #expect(out.count == 1)
        #expect(out.first?.action == .unanswered)
        #expect(tracker.pendingCount == 0)
    }

    @Test("Pending table is capped so a SYN flood cannot exhaust memory")
    func capped() {
        let tracker = HandshakeTracker()
        for port in 1000..<5200 { tracker.track(syn(srcPort: UInt16(port))) }
        #expect(tracker.pendingCount <= 4096)
    }
}
