import Testing
@testable import PortSentryCore

@Suite("Enrichment")
struct EnrichmentTests {

    @Test("Well-known ports map to a service name")
    func serviceNames() {
        #expect(ServiceNames.name(for: 22) == "SSH")
        #expect(ServiceNames.name(for: 443) == "HTTPS")
        #expect(ServiceNames.name(for: 3389) == "RDP")
        #expect(ServiceNames.name(for: 61234) == nil)
    }

    @Test("IPv4 addresses classify into the right category")
    func ipv4Categories() {
        #expect(IPClassifier.category(for: "127.0.0.1") == "Loopback")
        #expect(IPClassifier.category(for: "192.168.1.20") == "LAN")
        #expect(IPClassifier.category(for: "10.0.0.5") == "LAN")
        #expect(IPClassifier.category(for: "172.16.4.4") == "LAN")
        #expect(IPClassifier.category(for: "169.254.1.1") == "Link-local")
        #expect(IPClassifier.category(for: "224.0.0.251") == "Multicast")
        #expect(IPClassifier.category(for: "8.8.8.8") == "Public")
    }

    @Test("IPv6 addresses classify into the right category")
    func ipv6Categories() {
        #expect(IPClassifier.category(for: "::1") == "Loopback")
        #expect(IPClassifier.category(for: "fe80::1") == "Link-local")
        #expect(IPClassifier.category(for: "ff02::1") == "Multicast")
        #expect(IPClassifier.category(for: "2606:4700:4700::1111") == "Public")
    }
}
