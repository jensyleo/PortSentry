import Foundation
import Darwin
import OSLog

/// Client that connects to the `portsentryd` daemon socket and delivers the
/// received `IncomingEvent`s as an `AsyncStream`. Runs as a normal user.
public final class HelperClient: @unchecked Sendable {

    private let logger = Logger(subsystem: "com.jensyleo.portsentry", category: "helper-client")
    private let path: String

    private let lock = NSLock()
    private var fd: Int32 = -1
    private var thread: Thread?
    private var running = false
    private var _error: String?
    private var selection: CaptureSelection = .automatic
    private var _status: CaptureStatus?

    /// Where the daemon reports it is capturing; nil until it has said (or an old daemon).
    public var status: CaptureStatus? { lock.withLock { _status } }
    /// Called when the daemon's status changes.
    public var onStatus: (@Sendable (CaptureStatus) -> Void)?

    public init(path: String = HelperProtocol.socketPath) {
        self.path = path
    }

    /// Connection error message (e.g. helper not installed), or nil.
    public var connectionError: String? {
        lock.withLock { _error }
    }

    public func start() -> AsyncStream<IncomingEvent> {
        AsyncStream { continuation in
            self.lock.withLock {
                self.running = true
                self._error = nil
            }
            let thread = Thread { [weak self] in
                self?.connectAndRead(continuation: continuation)
            }
            thread.name = "com.jensyleo.portsentry.helper-client"
            self.lock.withLock { self.thread = thread }
            thread.start()

            continuation.onTermination = { [weak self] _ in self?.stop() }
        }
    }

    /// Connects to the daemon socket, retrying briefly to cover the case where
    /// the daemon was just installed and is still coming up.
    private func connectAndRead(continuation: AsyncStream<IncomingEvent>.Continuation) {
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let sunPathLen = 104 // sizeof(sockaddr_un.sun_path) on macOS
        _ = withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: sunPathLen) { dst in
                strncpy(dst, self.path, sunPathLen - 1)
            }
        }

        var connected: Int32 = -1
        let maxAttempts = 8
        for attempt in 0..<maxAttempts {
            guard lock.withLock({ running }) else { continuation.finish(); return }

            let sock = socket(AF_UNIX, SOCK_STREAM, 0)
            if sock >= 0 {
                let result = withUnsafePointer(to: &addr) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        connect(sock, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
                    }
                }
                if result == 0 { connected = sock; break }
                close(sock)
            }
            if attempt < maxAttempts - 1 { Thread.sleep(forTimeInterval: 0.3) } // between tries
        }

        guard connected >= 0 else {
            setError("The capture helper is not running.")
            continuation.finish()
            return
        }

        lock.withLock { fd = connected; _error = nil }
        sendSelection()
        readLoop(fd: connected, continuation: continuation)
    }

    /// Tells the daemon which interfaces to capture on. Remembered and re-sent after a reconnect.
    public func setSelection(_ new: CaptureSelection) {
        lock.withLock { selection = new }
        sendSelection()
    }

    private func sendSelection() {
        let (sel, sock) = lock.withLock { (selection, fd) }
        guard sock >= 0, var data = try? HelperProtocol.encoder().encode(ControlMessage.selection(sel)) else { return }
        data.append(0x0A)
        lock.withLock {
            _ = data.withUnsafeBytes { write(sock, $0.baseAddress, $0.count) }
        }
    }

    public func stop() {
        lock.withLock {
            running = false
            if fd >= 0 { close(fd); fd = -1 }
        }
    }

    // MARK: - Internal

    private func readLoop(fd: Int32, continuation: AsyncStream<IncomingEvent>.Continuation) {
        let decoder = HelperProtocol.decoder()
        let bufSize = 65536
        var buffer = [UInt8](repeating: 0, count: bufSize)
        var pending = Data()

        // Watchdog: the daemon recreates its socket file when it restarts. If the
        // file we connected to is gone or replaced, this connection is stale
        // (it would look "active" but never deliver anything) — end the stream
        // so the app reconnects.
        let connectedInode = Self.inode(of: path)

        while lock.withLock({ running }) {
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let ready = poll(&pfd, 1, 3000)
            if ready == 0 {
                if Self.inode(of: path) != connectedInode {
                    logger.notice("Helper socket was replaced; closing the stale connection")
                    break
                }
                continue
            }
            if ready < 0 { if errno == EINTR { continue }; break }
            let n = read(fd, &buffer, bufSize)
            if n <= 0 { break }
            pending.append(contentsOf: buffer[0..<n])

            // Process complete lines (newline-delimited JSON).
            while let nl = pending.firstIndex(of: 0x0A) {
                let lineData = pending.subdata(in: pending.startIndex..<nl)
                pending.removeSubrange(pending.startIndex...nl)
                guard !lineData.isEmpty else { continue }
                if ControlMessage.looksLikeControl(lineData) {
                    if case .status(let st)? = try? decoder.decode(ControlMessage.self, from: lineData) {
                        lock.withLock { _status = st }
                        onStatus?(st)
                    }
                    continue
                }
                if let event = try? decoder.decode(IncomingEvent.self, from: lineData) {
                    continuation.yield(event)
                }
            }
        }
        continuation.finish()
    }

    private static func inode(of path: String) -> UInt64? {
        var st = stat()
        return stat(path, &st) == 0 ? UInt64(st.st_ino) : nil
    }

    private func setError(_ message: String) {
        lock.withLock { _error = message }
        logger.error("\(message)")
    }
}
