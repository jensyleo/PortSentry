import Foundation

/// Matches an IP against a filter pattern. Supported forms:
///  - Exact:     `45.33.15.10`  (also IPv6, e.g. `fe80::1`)
///  - Wildcard:  `*` matches any run of characters — `192.168.1.*`, `10.0.*`,
///               `192.168.*.*`, `fe80:*`
///  - Range:     `A.B.C.D-E.F.G.H` (full range) or `A.B.C.D-N` (last-octet range),
///               e.g. `192.168.1.10-192.168.1.50` or `192.168.1.10-50` (IPv4)
public enum IPMatcher {

    /// True if `ip` matches `pattern`.
    public static func matches(_ pattern: String, _ ip: String) -> Bool {
        let p = pattern.trimmingCharacters(in: .whitespaces)
        guard !p.isEmpty else { return false }
        if p == ip { return true }
        if p.contains("-") { return matchesRange(p, ip) }
        if p.contains("*") { return matchesGlob(p, ip) }
        return false
    }

    /// True if `ip` matches any of the patterns.
    public static func matchesAny(_ patterns: some Sequence<String>, _ ip: String) -> Bool {
        patterns.contains { matches($0, ip) }
    }

    // MARK: - Glob (wildcard)

    private static func matchesGlob(_ pattern: String, _ ip: String) -> Bool {
        // Escape regex metacharacters, then turn the escaped `*` back into `.*`.
        let escaped = NSRegularExpression.escapedPattern(for: pattern)
        let regexString = "^" + escaped.replacingOccurrences(of: "\\*", with: ".*") + "$"
        guard let regex = try? NSRegularExpression(pattern: regexString) else { return false }
        let range = NSRange(ip.startIndex..., in: ip)
        return regex.firstMatch(in: ip, range: range) != nil
    }

    // MARK: - Range (IPv4)

    private static func matchesRange(_ pattern: String, _ ip: String) -> Bool {
        let parts = pattern.split(separator: "-", maxSplits: 1).map {
            $0.trimmingCharacters(in: .whitespaces)
        }
        guard parts.count == 2,
              let ipValue = ipv4Value(ip),
              let start = ipv4Value(parts[0])
        else { return false }

        let end: UInt32
        if parts[1].contains(".") {
            guard let e = ipv4Value(parts[1]) else { return false }
            end = e
        } else {
            // Last-octet shorthand: keep the first three octets of `start`.
            guard let lastOctet = UInt32(parts[1]), lastOctet <= 255 else { return false }
            end = (start & 0xFFFF_FF00) | lastOctet
        }

        let lo = min(start, end), hi = max(start, end)
        return ipValue >= lo && ipValue <= hi
    }

    /// Parses a dotted IPv4 string into a UInt32, or nil if not a valid IPv4.
    static func ipv4Value(_ s: String) -> UInt32? {
        let octets = s.split(separator: ".", omittingEmptySubsequences: false)
        guard octets.count == 4 else { return nil }
        var value: UInt32 = 0
        for octet in octets {
            guard let n = UInt32(octet), n <= 255 else { return nil }
            value = (value << 8) | n
        }
        return value
    }
}
