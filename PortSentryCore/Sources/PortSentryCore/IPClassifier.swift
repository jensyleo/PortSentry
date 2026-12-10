import Foundation

/// Classifies an IP address into a human-readable category (Module 7):
/// Loopback, LAN (private), Link-local, Multicast, Broadcast, Public.
public enum IPClassifier {

    public static func category(for ip: String) -> String {
        if ip.contains(":") { return categoryIPv6(ip) }
        return categoryIPv4(ip)
    }

    private static func categoryIPv4(_ ip: String) -> String {
        let parts = ip.split(separator: ".").compactMap { Int($0) }
        guard parts.count == 4 else { return "Unknown" }
        let (a, b) = (parts[0], parts[1])

        if a == 127 { return "Loopback" }
        if ip == "255.255.255.255" { return "Broadcast" }
        if a == 10 { return "LAN" }
        if a == 172, (16...31).contains(b) { return "LAN" }
        if a == 192, b == 168 { return "LAN" }
        if a == 169, b == 254 { return "Link-local" }
        if a == 100, (64...127).contains(b) { return "CGNAT" }
        if (224...239).contains(a) { return "Multicast" }
        if a == 0 { return "Unspecified" }
        return "Public"
    }

    private static func categoryIPv6(_ ip: String) -> String {
        let lower = ip.lowercased()
        if lower == "::1" { return "Loopback" }
        if lower == "::" { return "Unspecified" }
        if lower.hasPrefix("fe80") { return "Link-local" }
        if lower.hasPrefix("ff") { return "Multicast" }
        // Unique local addresses fc00::/7 (fc.. / fd..).
        if lower.hasPrefix("fc") || lower.hasPrefix("fd") { return "LAN" }
        return "Public"
    }
}
