import Foundation

/// Remembers the UDP conversations this machine started, so a datagram that
/// arrives from the same remote address and port on the same local port is
/// recognised as a *reply* (DNS, QUIC, NTP…) and not reported as an inbound
/// attempt. Entries are refreshed by every datagram we send and expire after
/// `ttl` seconds of silence.
public final class UDPFlowTable: @unchecked Sendable {

    private struct Key: Hashable {
        let localPort: Int, remoteIP: String, remotePort: Int
    }

    private let lock = NSLock()
    private var flows: [Key: Date] = [:]
    public let ttl: TimeInterval
    private let maxFlows = 8192

    public init(ttl: TimeInterval = 60) { self.ttl = ttl }

    public func noteSent(_ sent: UDPSent, now: Date = Date()) {
        lock.withLock {
            if flows.count >= maxFlows { flows = flows.filter { now.timeIntervalSince($0.value) < ttl } }
            if flows.count < maxFlows {
                flows[Key(localPort: sent.localPort, remoteIP: sent.remoteIP, remotePort: sent.remotePort)] = now
            }
        }
    }

    /// `true` if the inbound datagram answers something this machine sent.
    public func isReply(_ event: IncomingEvent, now: Date = Date()) -> Bool {
        let key = Key(localPort: event.dstPort, remoteIP: event.srcIP, remotePort: event.srcPort)
        return lock.withLock {
            guard let last = flows[key] else { return false }
            if now.timeIntervalSince(last) < ttl { return true }
            flows.removeValue(forKey: key)
            return false
        }
    }
}
