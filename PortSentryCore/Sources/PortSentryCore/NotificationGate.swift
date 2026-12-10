import Foundation

/// Decides, event by event, whether a recorded connection also raises a
/// notification — the "notify as much as possible, never flood the screen"
/// model.
///
/// Three independent layers, applied in order:
/// 1. **Rules** (`NotificationRules.allows`): source scope and port filters.
/// 2. **Repeat cooldown** per source + destination port + protocol: the same
///    connection seen again within the cooldown (a SYN retransmission, a
///    retry, a tight loop) is recorded but not notified. The number of
///    repeats held back is reported with the next notification for that key.
/// 3. **Burst guard** across all sources: at most `burstLimit` notifications
///    per `burstWindowSeconds` (a port scan can hit hundreds of ports). Excess
///    events are recorded, counted, and summarized in the next notification
///    allowed through.
///
/// A pure value-state type with an injectable clock, so it is fully unit
/// testable. Not thread-safe: use from one actor (the app model).
public struct NotificationGate: Sendable {

    public struct Decision: Sendable, Equatable {
        public enum Verdict: Sendable, Equatable {
            case notify
            case filtered      // rules said no
            case repeated      // inside the repeat cooldown
            case burstLimited  // over the burst budget
        }
        public let verdict: Verdict
        /// Repeats of this same connection held back since its last notification.
        public let repeatsHeldBack: Int
        /// Other events held back by the burst guard since the last notification.
        public let othersHeldBack: Int

        public var shouldNotify: Bool { verdict == .notify }
    }

    private struct KeyState {
        var lastNotified: Date
        var heldBack: Int
    }

    private var keys: [String: KeyState] = [:]
    private var recent: [Date] = []       // timestamps of allowed notifications
    private var burstHeldBack = 0

    public init() {}

    public mutating func evaluate(_ event: IncomingEvent, rules: NotificationRules, now: Date = Date()) -> Decision {
        guard rules.allows(event) else {
            return Decision(verdict: .filtered, repeatsHeldBack: 0, othersHeldBack: 0)
        }

        let key = "\(event.srcIP)|\(event.dstPort)|\(event.proto.rawValue)"

        // Layer 2 — repeat cooldown.
        if rules.cooldownSeconds > 0, var state = keys[key],
           now.timeIntervalSince(state.lastNotified) < TimeInterval(rules.cooldownSeconds) {
            state.heldBack += 1
            keys[key] = state
            return Decision(verdict: .repeated, repeatsHeldBack: 0, othersHeldBack: 0)
        }

        // Layer 3 — burst guard.
        if rules.burstLimit > 0 {
            let window = TimeInterval(max(1, rules.burstWindowSeconds))
            recent.removeAll { now.timeIntervalSince($0) >= window }
            if recent.count >= rules.burstLimit {
                burstHeldBack += 1
                // The connection itself still counts as seen for its own key so
                // its repeat counter keeps growing.
                var state = keys[key] ?? KeyState(lastNotified: .distantPast, heldBack: 0)
                state.heldBack += 1
                keys[key] = state
                return Decision(verdict: .burstLimited, repeatsHeldBack: 0, othersHeldBack: 0)
            }
            recent.append(now)
        }

        // Allowed: report and reset the counters.
        let repeats = keys[key]?.heldBack ?? 0
        let others = burstHeldBack
        burstHeldBack = 0
        keys[key] = KeyState(lastNotified: now, heldBack: 0)
        prune(now: now, cooldown: rules.cooldownSeconds)
        return Decision(verdict: .notify, repeatsHeldBack: repeats, othersHeldBack: others)
    }

    /// Keeps the key table bounded on a long-running monitor.
    private mutating func prune(now: Date, cooldown: Int) {
        guard keys.count > 512 else { return }
        let horizon = TimeInterval(max(cooldown, 60))
        keys = keys.filter { now.timeIntervalSince($0.value.lastNotified) < horizon }
    }
}
