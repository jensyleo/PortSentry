import Foundation
import Darwin

/// Asynchronous reverse-DNS resolver with an in-memory TTL cache (Modules 3 & 4).
/// The blocking `getnameinfo` runs off the actor on a background queue, so the
/// UI is never blocked.
public actor ReverseDNS {

    private struct Entry {
        let hostname: String?
        let expires: Date
    }

    private var cache: [String: Entry] = [:]
    private let ttl: TimeInterval

    public init(ttl: TimeInterval = 600) {
        self.ttl = ttl
    }

    /// Returns the reverse-DNS hostname for `ip`, or nil if none. Cached by TTL
    /// (negative results are cached too, to avoid repeated lookups).
    public func hostname(for ip: String, now: Date = Date()) async -> String? {
        if let entry = cache[ip], entry.expires > now { return entry.hostname }
        let resolved = await Self.reverseLookup(ip)
        cache[ip] = Entry(hostname: resolved, expires: now.addingTimeInterval(ttl))
        return resolved
    }

    private static func reverseLookup(_ ip: String) async -> String? {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .utility).async {
                continuation.resume(returning: blockingReverse(ip))
            }
        }
    }

    private static func blockingReverse(_ ip: String) -> String? {
        var storage = sockaddr_storage()
        var salen: socklen_t = 0

        if ip.contains(":") {
            var sa6 = sockaddr_in6()
            sa6.sin6_family = sa_family_t(AF_INET6)
            guard inet_pton(AF_INET6, ip, &sa6.sin6_addr) == 1 else { return nil }
            salen = socklen_t(MemoryLayout<sockaddr_in6>.size)
            withUnsafeBytes(of: &sa6) { src in
                withUnsafeMutableBytes(of: &storage) { dst in
                    dst.copyMemory(from: UnsafeRawBufferPointer(rebasing: src[0..<Int(salen)]))
                }
            }
        } else {
            var sa4 = sockaddr_in()
            sa4.sin_family = sa_family_t(AF_INET)
            guard inet_pton(AF_INET, ip, &sa4.sin_addr) == 1 else { return nil }
            salen = socklen_t(MemoryLayout<sockaddr_in>.size)
            withUnsafeBytes(of: &sa4) { src in
                withUnsafeMutableBytes(of: &storage) { dst in
                    dst.copyMemory(from: UnsafeRawBufferPointer(rebasing: src[0..<Int(salen)]))
                }
            }
        }

        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        let result = withUnsafePointer(to: &storage) { sp in
            sp.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                getnameinfo(sa, salen, &host, socklen_t(host.count), nil, 0, NI_NAMEREQD)
            }
        }
        guard result == 0 else { return nil }
        let name = host.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }
        return name.isEmpty ? nil : name
    }
}
