import Foundation

/// How the event table is ordered on screen.
public enum EventOrdering {
    /// Newest second first; within one second, by destination port ascending (a port scan
    /// that lands in a single second reads 20, 21, 22… instead of in the scanner's random
    /// probing order); events on the same port keep their incoming order.
    /// `events` is expected newest-first, as the app keeps it.
    public static func forDisplay(_ events: [IncomingEvent]) -> [IncomingEvent] {
        events.enumerated().sorted { a, b in
            let sa = Int(a.element.timestamp.timeIntervalSince1970)
            let sb = Int(b.element.timestamp.timeIntervalSince1970)
            if sa != sb { return sa > sb }
            if a.element.dstPort != b.element.dstPort { return a.element.dstPort < b.element.dstPort }
            return a.offset < b.offset
        }.map(\.element)
    }
}
