import Testing
@testable import PortSentryCore

@Suite("IPMatcher")
struct IPMatcherTests {

    @Test("Exact match")
    func exact() {
        #expect(IPMatcher.matches("45.33.15.10", "45.33.15.10"))
        #expect(!IPMatcher.matches("45.33.15.10", "45.33.15.11"))
    }

    @Test("Wildcard on the last octet")
    func wildcardLastOctet() {
        #expect(IPMatcher.matches("192.168.1.*", "192.168.1.55"))
        #expect(IPMatcher.matches("192.168.1.*", "192.168.1.1"))
        #expect(!IPMatcher.matches("192.168.1.*", "192.168.2.55"))
    }

    @Test("Wildcard on multiple octets and prefixes")
    func wildcardMultiple() {
        #expect(IPMatcher.matches("192.168.*.*", "192.168.9.9"))
        #expect(IPMatcher.matches("10.0.*", "10.0.3.7"))
        #expect(!IPMatcher.matches("10.0.*", "10.1.3.7"))
        // The literal dot must be present: 10.* does not match 100.x.
        #expect(!IPMatcher.matches("10.*", "100.0.0.1"))
        #expect(IPMatcher.matches("10.*", "10.20.30.40"))
    }

    @Test("Full IPv4 range")
    func fullRange() {
        #expect(IPMatcher.matches("192.168.1.10-192.168.1.50", "192.168.1.25"))
        #expect(IPMatcher.matches("192.168.1.10-192.168.1.50", "192.168.1.10"))
        #expect(IPMatcher.matches("192.168.1.10-192.168.1.50", "192.168.1.50"))
        #expect(!IPMatcher.matches("192.168.1.10-192.168.1.50", "192.168.1.9"))
        #expect(!IPMatcher.matches("192.168.1.10-192.168.1.50", "192.168.1.51"))
    }

    @Test("Last-octet range shorthand")
    func lastOctetRange() {
        #expect(IPMatcher.matches("192.168.1.10-50", "192.168.1.30"))
        #expect(!IPMatcher.matches("192.168.1.10-50", "192.168.1.60"))
        #expect(!IPMatcher.matches("192.168.1.10-50", "192.168.2.30"))
    }

    @Test("IPv6 exact and wildcard")
    func ipv6() {
        #expect(IPMatcher.matches("fe80::1", "fe80::1"))
        #expect(IPMatcher.matches("fe80:*", "fe80::abcd"))
    }

    @Test("matchesAny across a set")
    func any() {
        let patterns: Set<String> = ["10.0.0.1", "192.168.1.*", "172.16.0.1-172.16.0.9"]
        #expect(IPMatcher.matchesAny(patterns, "192.168.1.200"))
        #expect(IPMatcher.matchesAny(patterns, "172.16.0.5"))
        #expect(!IPMatcher.matchesAny(patterns, "8.8.8.8"))
    }
}
