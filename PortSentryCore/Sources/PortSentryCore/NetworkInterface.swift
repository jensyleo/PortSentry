import Foundation
import Darwin
import SystemConfiguration

/// Utilities to discover the default network interface and the local IPs.
public enum NetworkInterface {

    /// Name of the default-route interface (e.g. "en0").
    /// Returns "en0" if it cannot be determined.
    public static func defaultName() -> String {
        primaryName() ?? routeDefaultName()
    }

    /// The primary interface as the system itself reports it (`State:/Network/Global/IPv4`,
    /// then IPv6), without spawning a process. Nil when the Mac has no default route.
    public static func primaryName() -> String? {
        guard let store = SCDynamicStoreCreate(nil, "com.jensyleo.portsentry.primary" as CFString, nil, nil) else { return nil }
        for key in ["State:/Network/Global/IPv4", "State:/Network/Global/IPv6"] {
            if let dict = SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any],
               let name = dict["PrimaryInterface"] as? String, !name.isEmpty { return name }
        }
        return nil
    }

    private static func routeDefaultName() -> String {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/sbin/route")
        process.arguments = ["-n", "get", "default"]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = Pipe()
        do {
            try process.run()
            process.waitUntilExit()
        } catch {
            return "en0"
        }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        guard let output = String(data: data, encoding: .utf8) else { return "en0" }
        for line in output.split(separator: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("interface:") {
                return trimmed
                    .replacingOccurrences(of: "interface:", with: "")
                    .trimmingCharacters(in: .whitespaces)
            }
        }
        return "en0"
    }

    /// IPv4/IPv6 addresses assigned to the machine's interfaces.
    public static func localAddresses() -> Set<String> {
        var result = Set<String>()
        var ifap: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifap) == 0 else { return result }
        defer { freeifaddrs(ifap) }

        var ptr = ifap
        while let p = ptr {
            defer { ptr = p.pointee.ifa_next }
            guard let sa = p.pointee.ifa_addr else { continue }
            let family = sa.pointee.sa_family
            guard family == sa_family_t(AF_INET) || family == sa_family_t(AF_INET6) else { continue }

            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            let ok = getnameinfo(sa, socklen_t(sa.pointee.sa_len),
                                 &host, socklen_t(host.count),
                                 nil, 0, NI_NUMERICHOST)
            guard ok == 0 else { continue }
            let hostString = host.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }
            let ip = hostString.split(separator: "%").first.map(String.init) ?? ""
            if !ip.isEmpty { result.insert(ip) }
        }
        return result
    }

    /// Directed-broadcast addresses of the machine's IPv4 interfaces (e.g.
    /// `192.168.1.255`), which `localAddresses()` does not include.
    public static func broadcastAddresses() -> Set<String> {
        var result = Set<String>()
        var ifap: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifap) == 0 else { return result }
        defer { freeifaddrs(ifap) }

        var ptr = ifap
        while let p = ptr {
            defer { ptr = p.pointee.ifa_next }
            guard Int32(p.pointee.ifa_flags) & IFF_BROADCAST != 0,
                  let sa = p.pointee.ifa_dstaddr,
                  sa.pointee.sa_family == sa_family_t(AF_INET) else { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(sa, socklen_t(sa.pointee.sa_len), &host, socklen_t(host.count),
                              nil, 0, NI_NUMERICHOST) == 0 else { continue }
            result.insert(host.withUnsafeBufferPointer { String(cString: $0.baseAddress!) })
        }
        return result
    }
}
