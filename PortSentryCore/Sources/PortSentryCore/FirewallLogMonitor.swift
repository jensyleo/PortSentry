import Foundation
import OSLog

/// Watches the macOS Application Firewall (`socketfilterfw`) via Unified Logging
/// (`log stream`) and reports **blocked** connections.
///
/// It is best-effort: the ALF message format is not a stable API and may vary
/// between macOS versions. If a line cannot be parsed, it is skipped silently.
public final class FirewallLogMonitor: Sendable {

    private let logger = Logger(subsystem: "com.jensyleo.portsentry", category: "firewall")

    private final class State: @unchecked Sendable {
        var process: Process?
        var continuation: AsyncStream<IncomingEvent>.Continuation?
    }
    private let state = State()
    private let lock = NSLock()

    public init() {}

    /// Starts streaming the firewall log. Returns a stream of `blocked` events.
    /// Requires the firewall to be enabled with logging; otherwise no events
    /// will simply arrive.
    public func start() -> AsyncStream<IncomingEvent> {
        AsyncStream { continuation in
            lock.withLock { state.continuation = continuation }
            launch(continuation: continuation)
            continuation.onTermination = { [self] _ in stop() }
        }
    }

    public func stop() {
        lock.withLock {
            state.process?.terminate()
            state.process = nil
            state.continuation?.finish()
            state.continuation = nil
        }
    }

    private func launch(continuation: AsyncStream<IncomingEvent>.Continuation) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/log")
        process.arguments = [
            "stream",
            "--style", "ndjson",
            "--predicate",
            #"process == "socketfilterfw" OR subsystem == "com.apple.alf""#
        ]

        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = Pipe()

        let handle = pipe.fileHandleForReading
        handle.readabilityHandler = { [weak self] fh in
            let data = fh.availableData
            guard !data.isEmpty, let text = String(data: data, encoding: .utf8) else { return }
            for line in text.split(separator: "\n") {
                self?.parse(line: String(line), into: continuation)
            }
        }

        do {
            try process.run()
            lock.withLock { state.process = process }
            logger.info("Firewall streaming started")
        } catch {
            logger.error("Could not start 'log stream': \(error.localizedDescription)")
            continuation.finish()
        }
    }

    /// Attempts to extract IP:port from an ndjson line of the ALF log.
    private func parse(line: String, into continuation: AsyncStream<IncomingEvent>.Continuation) {
        guard let data = line.data(using: .utf8),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let message = json["eventMessage"] as? String
        else { return }

        // Only block/deny messages are relevant.
        let lower = message.lowercased()
        guard lower.contains("deny") || lower.contains("block") else { return }

        guard let endpoint = Self.firstIPPort(in: message) else { return }

        let event = IncomingEvent(
            srcIP: endpoint.ip,
            srcPort: 0,
            dstIP: "self",
            dstPort: endpoint.port,
            proto: lower.contains("udp") ? .udp : .tcp,
            action: .blocked,
            severity: .critical,
            source: .firewall,
            detail: String(message.prefix(200))
        )
        continuation.yield(event)
    }

    /// Finds the first `IP:port` pattern (IPv4) in free text.
    static func firstIPPort(in text: String) -> (ip: String, port: Int)? {
        // IPv4:port  ->  1-3 digit groups . ... : port
        let pattern = #"(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})"#
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return nil }
        let range = NSRange(text.startIndex..., in: text)
        guard let match = regex.firstMatch(in: text, range: range),
              let ipRange = Range(match.range(at: 1), in: text),
              let portRange = Range(match.range(at: 2), in: text),
              let port = Int(text[portRange])
        else { return nil }
        return (String(text[ipRange]), port)
    }
}
