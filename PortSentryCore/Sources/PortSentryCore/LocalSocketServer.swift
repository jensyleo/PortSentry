import Foundation
import Darwin
import OSLog

/// The daemon's Unix socket server. Accepts connections (verifying the peer)
/// and broadcasts data to all connected clients.
public final class LocalSocketServer: @unchecked Sendable {

    private let logger = Logger(subsystem: "com.jensyleo.portsentry", category: "socket-server")
    private let path: String
    private let verifyPeer: (@Sendable (Int32) -> Bool)?

    private let lock = NSLock()
    private var listenFD: Int32 = -1
    private var clients: [Int32] = []
    private var running = false
    private var acceptThread: Thread?

    public init(path: String, verifyPeer: (@Sendable (Int32) -> Bool)? = nil) {
        self.path = path
        self.verifyPeer = verifyPeer
    }

    public enum SocketError: Error, LocalizedError {
        case create(String), bind(String), listen(String)
        public var errorDescription: String? {
            switch self {
            case .create(let m): return "socket(): \(m)"
            case .bind(let m): return "bind(): \(m)"
            case .listen(let m): return "listen(): \(m)"
            }
        }
    }

    /// Creates the socket and starts the accept loop. `ownerUID`, if given,
    /// becomes the socket owner (mode 0600 → only that user can connect).
    public func start(ownerUID: uid_t?) throws {
        unlink(path)

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw SocketError.create(errnoString()) }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let sunPathLen = 104 // sizeof(sockaddr_un.sun_path) on macOS
        _ = withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: sunPathLen) { dst in
                strncpy(dst, path, sunPathLen - 1)
            }
        }

        let bindResult = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bindResult == 0 else { let e = errnoString(); close(fd); throw SocketError.bind(e) }

        guard listen(fd, 8) == 0 else { let e = errnoString(); close(fd); throw SocketError.listen(e) }

        // Only the owning user may connect.
        chmod(path, 0o600)
        if let uid = ownerUID { chown(path, uid, gid_t(0)) }

        lock.withLock {
            listenFD = fd
            running = true
        }

        let thread = Thread { [weak self] in self?.acceptLoop() }
        thread.name = "com.jensyleo.portsentry.accept"
        lock.withLock { acceptThread = thread }
        thread.start()

        logger.info("Socket listening on \(self.path)")
    }

    public func stop() {
        lock.withLock {
            running = false
            if listenFD >= 0 { close(listenFD); listenFD = -1 }
            for c in clients { close(c) }
            clients.removeAll()
        }
        unlink(path)
    }

    /// Broadcasts `data` to all clients. Closes those that fail.
    public func broadcast(_ data: Data) {
        lock.withLock {
            guard !clients.isEmpty else { return }
            var dead: [Int32] = []
            for c in clients {
                let ok = data.withUnsafeBytes { raw -> Int in
                    guard let base = raw.baseAddress else { return 0 }
                    return write(c, base, raw.count)
                }
                if ok <= 0 { dead.append(c) }
            }
            for d in dead {
                close(d)
                clients.removeAll { $0 == d }
            }
        }
    }

    public func clientCount() -> Int {
        lock.withLock { clients.count }
    }

    // MARK: - Internal

    private func acceptLoop() {
        while lock.withLock({ running }) {
            let client = accept(listenFD, nil, nil)
            if client < 0 {
                if !lock.withLock({ running }) { break }
                continue
            }
            // A closed client must give EPIPE, never kill the daemon with SIGPIPE.
            var on: Int32 = 1
            setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
            if let verify = verifyPeer, !verify(client) {
                logger.notice("Connection rejected (unauthorized peer)")
                close(client)
                continue
            }
            lock.withLock { clients.append(client) }
            logger.info("Authorized client connected")
        }
    }

    private func errnoString() -> String { String(cString: strerror(errno)) }
}
