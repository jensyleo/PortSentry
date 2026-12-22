import Foundation
import OSLog

/// Runs one BPF capture per interface and merges them into a single stream. Every few
/// seconds it compares the interfaces that should be captured (all the active ones, or the
/// user's choice) with the ones running: new ones — a USB Ethernet adapter, a VPN coming
/// up — start, vanished ones stop, and one whose addresses changed restarts so the filter
/// that drops this Mac's own traffic stays right.
public final class CaptureSupervisor: @unchecked Sendable {

    private struct Running {
        let monitor: BPFCaptureMonitor
        let signature: String
        let task: Task<Void, Never>
    }

    private let logger = Logger(subsystem: "com.jensyleo.portsentry", category: "supervisor")
    private let lock = NSLock()
    private var running: [String: Running] = [:]
    private var failed: [String: String] = [:]
    private var selection: CaptureSelection
    private var continuation: AsyncStream<IncomingEvent>.Continuation?
    private var stopped = false
    private var lastReported: CaptureStatus?
    private let pollInterval: TimeInterval

    /// Called (on a background thread) whenever the status changes, and on every poll
    /// when `repeatStatus` is true so a client that just connected learns it soon.
    public var onStatus: (@Sendable (CaptureStatus) -> Void)?

    public init(selection: CaptureSelection = .automatic, pollInterval: TimeInterval = 3) {
        self.selection = selection
        self.pollInterval = pollInterval
    }

    public func start() -> AsyncStream<IncomingEvent> {
        AsyncStream { continuation in
            lock.withLock { self.continuation = continuation }
            reconcile()
            let thread = Thread { [weak self] in
                while let self, !self.lock.withLock({ self.stopped }) {
                    Thread.sleep(forTimeInterval: self.pollInterval)
                    self.reconcile()
                }
            }
            thread.name = "com.jensyleo.portsentry.supervisor"
            thread.start()
            continuation.onTermination = { [weak self] _ in self?.stop() }
        }
    }

    public func setSelection(_ new: CaptureSelection) {
        let changed = lock.withLock { () -> Bool in
            guard selection != new else { return false }
            selection = new
            return true
        }
        if changed { reconcile() }
    }

    public var status: CaptureStatus {
        lock.withLock { CaptureStatus(capturing: running.keys.sorted(), failed: failed) }
    }

    public func stop() {
        let all = lock.withLock { () -> [Running] in
            stopped = true
            let list = Array(running.values)
            running = [:]
            return list
        }
        for r in all { r.monitor.stop(); r.task.cancel() }
        lock.withLock { continuation?.finish(); continuation = nil }
    }

    // MARK: - Reconcile

    private func reconcile() {
        let (sel, isStopped) = lock.withLock { (selection, stopped) }
        guard !isStopped else { return }
        let available = CaptureInterface.current()
        let wanted = Set(sel.resolve(available: available))
        let signatures = Dictionary(uniqueKeysWithValues: available.map { ($0.name, $0.addresses.sorted().joined(separator: ",")) })

        // Stop what is no longer wanted, has vanished, or whose addresses changed.
        let toStop = lock.withLock { () -> [(String, Running)] in
            var out: [(String, Running)] = []
            for (name, r) in running where !wanted.contains(name) || signatures[name] != r.signature {
                out.append((name, r))
            }
            for (name, _) in out { running[name] = nil }
            failed = failed.filter { wanted.contains($0.key) }
            return out
        }
        for (name, r) in toStop {
            r.monitor.stop(); r.task.cancel()
            logger.info("Stopped capture on \(name)")
        }

        // Start what is wanted and not running.
        for name in wanted.sorted() {
            let isRunning = lock.withLock { running[name] != nil }
            if isRunning { continue }
            startCapture(on: name, signature: signatures[name] ?? "")
        }
        report()
    }

    private func startCapture(on name: String, signature: String) {
        let monitor = BPFCaptureMonitor()
        let stream = monitor.start(interface: name)
        if let error = monitor.startupError {
            let isNew = lock.withLock { () -> Bool in
                let new = failed[name] != error
                failed[name] = error
                return new
            }
            if isNew { logger.error("Capture on \(name) failed: \(error)") }
            return
        }
        let task = Task { [weak self] in
            for await event in stream { self?.lock.withLock { self?.continuation }?.yield(event) }
            // The interface went away (cable pulled, VPN down): forget it; the next
            // poll starts it again if it is still wanted.
            self?.ended(name)
        }
        lock.withLock { running[name] = Running(monitor: monitor, signature: signature, task: task); failed[name] = nil }
        logger.info("Capturing on \(name)")
    }

    private func ended(_ name: String) {
        let removed = lock.withLock { () -> Bool in
            guard let r = running[name] else { return false }
            r.monitor.stop()
            running[name] = nil
            return true
        }
        if removed { logger.notice("Capture on \(name) ended"); report() }
    }

    private func report() {
        let current = status
        let changed = lock.withLock { () -> Bool in
            defer { lastReported = current }
            return lastReported != current
        }
        if changed { onStatus?(current) }
    }

    /// Sends the status again (a client connected).
    public func resendStatus() { onStatus?(status) }
}
