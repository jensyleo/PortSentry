import Foundation
import OSLog

/// Coordinates capture and the event pipeline.
///
/// Basic phase (current): the source is the privileged daemon `portsentryd`,
/// which the app connects to via `HelperClient` (Unix socket). Each inbound
/// attempt (TCP SYN / UDP / ICMP) is persisted in the `EventStore` and published
/// to the UI as-is, without the detection engine.
///
/// Extension point: to re-enable the honeypot, firewall, or the `DetectionEngine`
/// (port scan / flood, later phases), plug their streams into `start()` and pass
/// events through `engine.process(_:)` before `handle`.
public actor MonitorService {

    private let logger = Logger(subsystem: "com.jensyleo.portsentry", category: "service")

    private let client: HelperClient
    private let store: EventStore
    private let reverseDNS = ReverseDNS()

    private var config: MonitorConfiguration
    private var running = false
    private var captureTask: Task<Void, Never>?

    private var outContinuation: AsyncStream<IncomingEvent>.Continuation?

    public init(config: MonitorConfiguration, store: EventStore, client: HelperClient = HelperClient()) {
        self.config = config
        self.store = store
        self.client = client
    }

    public var isRunning: Bool { running }

    /// Starts monitoring by connecting to the daemon. The stream emits each event.
    public func start() -> AsyncStream<IncomingEvent> {
        let (stream, continuation) = AsyncStream<IncomingEvent>.makeStream()
        outContinuation = continuation
        guard !running else { return stream }
        running = true

        client.setSelection(config.captureSelection)
        client.onStatus = { [weak self] status in Task { await self?.statusChanged(status) } }
        let captureStream = client.start()
        captureTask = Task { [weak self] in
            for await event in captureStream {
                await self?.handle(event)
            }
            await self?.captureEnded()
        }

        logger.info("MonitorService started (helper)")
        return stream
    }

    /// The helper connection ended on its own (daemon restarted, socket replaced, helper
    /// stopped). Ends the outgoing stream too, so whoever consumes it learns that
    /// monitoring is no longer live and can reconnect, instead of showing "active" forever.
    private func captureEnded() {
        guard running else { return }   // a deliberate stop() already finished everything
        running = false
        client.stop()
        captureTask = nil
        outContinuation?.finish()
        outContinuation = nil
        logger.notice("Helper connection lost; MonitorService ended")
    }

    public func stop() {
        guard running else { return }
        running = false
        client.stop()
        captureTask?.cancel()
        captureTask = nil
        outContinuation?.finish()
        outContinuation = nil
        logger.info("MonitorService stopped")
    }

    public func update(config: MonitorConfiguration) {
        // App-side filters take effect here; the interface choice goes to the daemon.
        if config.captureSelection != self.config.captureSelection {
            client.setSelection(config.captureSelection)
        }
        self.config = config
    }

    private var statusHandler: (@Sendable (CaptureStatus) -> Void)?
    public func setStatusHandler(_ handler: (@Sendable (CaptureStatus) -> Void)?) { statusHandler = handler }
    private func statusChanged(_ status: CaptureStatus) { statusHandler?(status) }

    /// Connection error with the helper (e.g. not installed / not running), or nil.
    public func captureStartupError() -> String? {
        client.connectionError
    }

    // MARK: - Pipeline

    private func handle(_ event: IncomingEvent) async {
        // Ignored-IP filter, supporting exact IPs, wildcards (*) and ranges (-).
        guard !IPMatcher.matchesAny(config.ignoredIPs, event.srcIP) else { return }
        // Broadcast / multicast filter (optional, per protocol): discovery chatter.
        if config.discoveryFilter.ignores(event) { return }
        // ICMP: only the message kinds the user enabled.
        if event.proto == .icmp, !config.icmpKinds.contains(ICMPKind.of(detail: event.detail)) { return }

        // Unprivileged enrichment (process/PID/user are already set by the daemon):
        // service name, IP category (instant) and reverse DNS (async, bounded).
        let service = ServiceNames.name(for: event.dstPort)
        let category = IPClassifier.category(for: event.srcIP)
        let hostname = await resolveHostname(event.srcIP)
        let enriched = event.enriched(service: service, hostname: hostname, ipCategory: category)

        do { try await store.insert(enriched) }
        catch { logger.error("Could not persist event: \(error.localizedDescription)") }
        outContinuation?.yield(enriched)
    }

    /// Reverse DNS with a bounded wait so the pipeline never stalls on a slow
    /// resolver. Cached results (including negatives) return instantly.
    private func resolveHostname(_ ip: String) async -> String? {
        await withTaskGroup(of: String?.self) { group in
            group.addTask { await self.reverseDNS.hostname(for: ip) }
            group.addTask { try? await Task.sleep(for: .milliseconds(1500)); return nil }
            let first = await group.next() ?? nil
            group.cancelAll()
            return first
        }
    }
}
