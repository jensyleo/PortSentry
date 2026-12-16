import Foundation

/// Settles each inbound SYN by pairing it with the answer this machine sends:
/// SYN+ACK → accepted, RST → rejected, nothing within `timeout` → no response
/// (firewall drop or stealth mode). Pure bookkeeping with an injectable clock,
/// so it is fully unit-testable.
public final class HandshakeTracker: @unchecked Sendable {

    private struct Key: Hashable {
        let remoteIP: String, remotePort: Int, localPort: Int
    }

    private let lock = NSLock()
    private var pending: [Key: (event: IncomingEvent, since: Date)] = [:]

    /// How long to wait for our answer before calling the attempt unanswered.
    /// Longer than the first SYN retransmit (~1 s) so retries collapse into one.
    public let timeout: TimeInterval

    /// Hard cap so a SYN flood cannot grow memory without bound.
    private let maxPending = 4096

    public init(timeout: TimeInterval = 1.5) { self.timeout = timeout }

    /// Registers an inbound SYN. A retransmit of an already-pending SYN is
    /// absorbed (returns `false`).
    @discardableResult
    public func track(_ event: IncomingEvent, now: Date = Date()) -> Bool {
        let key = Key(remoteIP: event.srcIP, remotePort: event.srcPort, localPort: event.dstPort)
        return lock.withLock {
            if pending[key] != nil { return false }
            if pending.count >= maxPending { return false }
            pending[key] = (event, now)
            return true
        }
    }

    /// Pairs one of our answers with its pending SYN; `nil` if none matches.
    public func resolve(_ response: TCPResponse) -> IncomingEvent? {
        let key = Key(remoteIP: response.remoteIP, remotePort: response.remotePort,
                      localPort: response.localPort)
        let entry = lock.withLock { pending.removeValue(forKey: key) }
        guard let event = entry?.event else { return nil }
        switch response.kind {
        case .accepted: return event.resolved(action: .accepted)
        case .rejected: return event.resolved(action: .rejected)
        }
    }

    /// Returns (and forgets) every SYN that waited longer than `timeout`.
    public func expire(now: Date = Date()) -> [IncomingEvent] {
        lock.withLock {
            let stale = pending.filter { now.timeIntervalSince($0.value.since) >= timeout }
            for key in stale.keys { pending.removeValue(forKey: key) }
            return stale.values.map(\.event)
                .sorted { $0.timestamp < $1.timestamp }
                .map { $0.resolved(action: .unanswered, detail: "No response (filtered or stealth)") }
        }
    }

    public var pendingCount: Int { lock.withLock { pending.count } }
}
