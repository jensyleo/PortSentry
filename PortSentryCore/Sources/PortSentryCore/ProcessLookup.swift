import Foundation
import Darwin
import CBPF

/// Owner process of a local socket.
public struct ProcessOwner: Sendable {
    public let pid: Int
    public let name: String
    public let user: String?
}

/// Resolves which local process owns the destination port of an inbound
/// connection (Module 6). Uses `libproc` via the `CBPF` shim, so it must run in
/// the privileged daemon (root) to see processes owned by other users.
///
/// Results are cached briefly (listeners are stable) to avoid scanning every
/// process on every packet.
public final class ProcessLookup: @unchecked Sendable {

    private struct CacheEntry {
        let owner: ProcessOwner?
        let expires: Date
    }

    private let lock = NSLock()
    private var cache: [String: CacheEntry] = [:]
    private let ttl: TimeInterval

    public init(ttl: TimeInterval = 8) {
        self.ttl = ttl
    }

    /// Returns the process listening on `port` for `proto`, or nil. ICMP and
    /// port 0 have no owning socket.
    public func owner(proto: NetworkProtocol, port: Int, now: Date = Date()) -> ProcessOwner? {
        guard proto != .icmp, port > 0 else { return nil }
        let key = "\(proto.rawValue):\(port)"
        if let entry = lock.withLock({ cache[key] }), entry.expires > now {
            return entry.owner
        }
        let owner = resolve(proto: proto, port: port)
        lock.withLock { cache[key] = CacheEntry(owner: owner, expires: now.addingTimeInterval(ttl)) }
        return owner
    }

    private func resolve(proto: NetworkProtocol, port: Int) -> ProcessOwner? {
        let protoNum: Int32 = proto == .tcp ? 6 : 17
        var uid: UInt32 = 0
        let pid = cbpf_pid_for_local_port(protoNum, UInt16(port), &uid)
        guard pid > 0 else { return nil }

        var buf = [CChar](repeating: 0, count: 4096)
        let n = cbpf_pid_path(pid, &buf, Int32(buf.count))
        let path = n > 0 ? buf.withUnsafeBufferPointer { String(cString: $0.baseAddress!) } : ""
        let name = path.isEmpty ? "pid \(pid)" : (path as NSString).lastPathComponent

        var user: String?
        if let pw = getpwuid(uid) {
            user = String(cString: pw.pointee.pw_name)
        }
        return ProcessOwner(pid: Int(pid), name: name, user: user)
    }
}
