import Foundation
import OSLog
import CBPF

/// Inbound packet capture via BPF (`/dev/bpf`). Sees **all** inbound TCP
/// connection attempts (inbound SYN), UDP datagrams and ICMP toward **any
/// port**, whether or not a service is listening.
///
/// Requires privileges to open `/dev/bpf` (root, or membership in the
/// `access_bpf` group via a ChmodBPF-style helper). Without them, `start`
/// finishes the stream immediately and `startupError` describes the problem.
public final class BPFCaptureMonitor: @unchecked Sendable {

    private let logger = Logger(subsystem: "com.jensyleo.portsentry", category: "bpf")
    private let lock = NSLock()

    private var fd: Int32 = -1
    private var thread: Thread?
    private var running = false
    private var _startupError: String?

    /// Diagnostic: report every inbound TCP packet with its flags.
    private let reportAllTCP: Bool

    public init(reportAllTCP: Bool = false) { self.reportAllTCP = reportAllTCP }

    /// Last human-readable startup error (nil if it started fine).
    public var startupError: String? {
        lock.withLock { _startupError }
    }

    /// Starts capture on the given interface (or the default-route one).
    /// The stream emits one `IncomingEvent` per detected inbound attempt.
    public func start(interface: String? = nil) -> AsyncStream<IncomingEvent> {
        AsyncStream { continuation in
            let ifname = interface ?? NetworkInterface.defaultName()
            let localIPs = NetworkInterface.localAddresses()
            let broadcastIPs = NetworkInterface.broadcastAddresses()

            var buflen: UInt32 = 0
            var dlt: Int32 = 0
            let descriptor = ifname.withCString { cbpf_open($0, &buflen, &dlt) }

            guard descriptor >= 0 else {
                let err = String(cString: strerror(errno))
                let message = "Could not open /dev/bpf on \(ifname): \(err). "
                    + "Run the app with privileges (sudo) or install the BPF access helper."
                self.lock.withLock { self._startupError = message }
                self.logger.error("\(message)")
                continuation.finish()
                return
            }

            let link = Self.linkLayer(from: dlt)
            self.lock.withLock {
                self.fd = descriptor
                self.running = true
                self._startupError = nil
            }
            self.logger.info("BPF capture started on \(ifname) (dlt=\(dlt), buf=\(buflen))")

            let bufSize = Int(buflen)
            let tracker = HandshakeTracker()
            let flows = UDPFlowTable()
            let thread = Thread { [weak self] in
                self?.captureLoop(fd: descriptor, buflen: bufSize,
                                  link: link, localIPs: localIPs, broadcastIPs: broadcastIPs,
                                  tracker: tracker, flows: flows, continuation: continuation)
            }
            // Flushes SYNs that never got an answer (firewall drop / stealth).
            let sweeper = Thread { [weak self] in
                while self?.lock.withLock({ self?.running ?? false }) == true {
                    for event in tracker.expire() { continuation.yield(event) }
                    Thread.sleep(forTimeInterval: 0.25)
                }
            }
            sweeper.name = "com.jensyleo.portsentry.bpf.sweeper"
            sweeper.start()
            thread.name = "com.jensyleo.portsentry.bpf"
            thread.stackSize = 512 * 1024
            self.lock.withLock { self.thread = thread }
            thread.start()

            continuation.onTermination = { [weak self] _ in self?.stop() }
        }
    }

    public func stop() {
        lock.withLock {
            guard running else { return }
            running = false
            if fd >= 0 { cbpf_close(fd); fd = -1 }
            thread = nil
        }
    }

    // MARK: - Capture loop

    private func captureLoop(fd: Int32, buflen: Int, link: LinkLayer,
                             localIPs: Set<String>, broadcastIPs: Set<String>, tracker: HandshakeTracker, flows: UDPFlowTable,
                             continuation: AsyncStream<IncomingEvent>.Continuation) {
        let parser = PacketParser(localIPs: localIPs, broadcastIPs: broadcastIPs, reportAllTCP: reportAllTCP)
        let buffer = UnsafeMutableRawPointer.allocate(byteCount: buflen, alignment: 16)
        defer { buffer.deallocate() }

        while lock.withLock({ running }) {
            let n = cbpf_read_buffer(fd, buffer.assumingMemoryBound(to: UInt8.self), UInt32(buflen))
            if n <= 0 {
                // fd closed (stop) or error → leave the loop.
                if !lock.withLock({ running }) { break }
                if n < 0 { break }
                continue
            }

            var offset: Int = 0
            while offset < n {
                var pktPtr: UnsafePointer<UInt8>?
                var caplen: UInt32 = 0
                var next: Int = 0
                let found = cbpf_next_packet(
                    buffer.assumingMemoryBound(to: UInt8.self), n, offset,
                    &pktPtr, &caplen, &next
                )
                guard found == 1, let pktPtr else { break }

                let raw = UnsafeRawBufferPointer(start: pktPtr, count: Int(caplen))
                if let response = parser.parseResponse(raw, link: link) {
                    // Our own SYN+ACK / RST / ICMP port unreachable: settle the pending item.
                    if let settled = tracker.resolve(response) { continuation.yield(settled) }
                } else if let sent = parser.parseUDPSent(raw, link: link) {
                    // A datagram we send is either an answer to a pending inbound one
                    // (the service replied) or the start of a conversation of ours.
                    flows.noteSent(sent)
                    let answer = PacketResponse(proto: .udp, remoteIP: sent.remoteIP,
                                                remotePort: sent.remotePort,
                                                localPort: sent.localPort, kind: .accepted)
                    if let settled = tracker.resolve(answer) { continuation.yield(settled) }
                } else if let event = parser.parse(raw, link: link) {
                    // Attempts wait for our answer; scan probes and the diagnostic
                    // mode are reported at once. UDP replies to our own traffic are dropped.
                    if event.proto == .udp, flows.isReply(event) {
                        // not an inbound attempt
                    } else if reportAllTCP || event.detail != nil
                                || (event.proto != .tcp && event.proto != .udp) {
                        continuation.yield(event)
                    } else {
                        tracker.track(event)
                    }
                }
                if next <= offset { break }   // anti-loop safeguard
                offset = next
            }
        }
        continuation.finish()
    }

    // MARK: - Link layer

    private static func linkLayer(from dlt: Int32) -> LinkLayer {
        switch dlt {
        case cbpf_dlt_en10mb(): return .ethernet
        case cbpf_dlt_null():   return .null
        default:                return .raw
        }
    }
}
