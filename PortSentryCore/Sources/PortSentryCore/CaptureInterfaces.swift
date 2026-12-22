import Foundation
import Darwin

/// A network interface that traffic can be captured on.
public struct CaptureInterface: Sendable, Equatable, Identifiable, Codable {
    public var name: String
    /// Numeric addresses assigned to it (no zone suffix).
    public var addresses: [String]
    public var id: String { name }

    public init(name: String, addresses: [String]) {
        self.name = name
        self.addresses = addresses
    }

    /// Interface families that never carry traffic addressed to this Mac in a useful way:
    /// loopback, Apple Wireless Direct Link, low-latency WLAN, packet taps, tunnels the
    /// system keeps for itself, access point and NAN interfaces.
    static let excludedPrefixes = ["lo", "awdl", "llw", "pktap", "anpi", "gif", "stf", "ap", "nan", "XHC", "ipsec"]

    /// Whether an interface is worth capturing on: not one of the excluded families and with
    /// at least one routable address. Interfaces with no address (members of a bridge, a
    /// cable that is not plugged in) or only link-local ones (the system's own tunnels) carry
    /// nothing anybody could aim at this Mac.
    public static func isCandidate(name: String, addresses: [String]) -> Bool {
        if excludedPrefixes.contains(where: { name.hasPrefix($0) }) { return false }
        return addresses.contains(where: isRoutable)
    }

    static func isRoutable(_ address: String) -> Bool {
        if address.contains(":") {
            let a = address.lowercased()
            return !(a == "::1" || a.hasPrefix("fe8") || a.hasPrefix("fe9") || a.hasPrefix("fea") || a.hasPrefix("feb") || a == "::")
        }
        return !(address.hasPrefix("127.") || address.hasPrefix("169.254.") || address == "0.0.0.0")
    }

    /// A name that is safe to hand to the capture daemon.
    public static func isValidName(_ name: String) -> Bool {
        guard (2...16).contains(name.count), let first = name.unicodeScalars.first,
              CharacterSet.letters.contains(first) else { return false }
        return name.unicodeScalars.allSatisfy { CharacterSet.alphanumerics.contains($0) }
    }

    /// Every interface that is up and not loopback, with its addresses (candidates or not).
    public static func current() -> [CaptureInterface] {
        var byName: [String: [String]] = [:]
        var order: [String] = []
        var ifap: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifap) == 0 else { return [] }
        defer { freeifaddrs(ifap) }
        var ptr = ifap
        while let p = ptr {
            defer { ptr = p.pointee.ifa_next }
            let flags = Int32(p.pointee.ifa_flags)
            guard flags & IFF_UP != 0, flags & IFF_LOOPBACK == 0 else { continue }
            let name = String(cString: p.pointee.ifa_name)
            if byName[name] == nil { byName[name] = []; order.append(name) }
            guard let sa = p.pointee.ifa_addr else { continue }
            let family = sa.pointee.sa_family
            guard family == sa_family_t(AF_INET) || family == sa_family_t(AF_INET6) else { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(sa, socklen_t(sa.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 else { continue }
            let text = host.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }
            byName[name]?.append(text.split(separator: "%").first.map(String.init) ?? text)
        }
        return order.map { CaptureInterface(name: $0, addresses: byName[$0] ?? []) }
    }

    /// The interfaces capture should use when the user did not choose.
    public static func candidates() -> [CaptureInterface] {
        current().filter { isCandidate(name: $0.name, addresses: $0.addresses) }
    }
}

/// Which interfaces to capture on.
public struct CaptureSelection: Sendable, Codable, Equatable {
    /// `defaultRoute`: only the interface the Mac reaches the Internet through.
    /// `automatic`: every interface that has an address. `selected`: the user's list.
    public enum Mode: String, Sendable, Codable { case automatic, selected, defaultRoute }
    public var mode: Mode
    public var names: [String]

    public init(mode: Mode = .automatic, names: [String] = []) {
        self.mode = mode
        self.names = names
    }

    public static let automatic = CaptureSelection()

    /// The interface names to capture on, given what exists now.
    public func resolve(available: [CaptureInterface], primary: String? = nil) -> [String] {
        switch mode {
        case .defaultRoute:
            guard let primary, available.contains(where: { $0.name == primary }) else { return [] }
            return [primary]
        case .automatic:
            return available.filter { CaptureInterface.isCandidate(name: $0.name, addresses: $0.addresses) }.map(\.name)
        case .selected:
            let present = Set(available.map(\.name))
            return names.filter { CaptureInterface.isValidName($0) && present.contains($0) }
        }
    }
}

/// What the daemon reports back: where it is capturing and where it could not.
public struct CaptureStatus: Sendable, Codable, Equatable {
    public var capturing: [String]
    public var failed: [String: String]
    public init(capturing: [String] = [], failed: [String: String] = [:]) {
        self.capturing = capturing
        self.failed = failed
    }
}

/// The two kinds of line besides events: the app's choice (app → daemon) and the daemon's
/// status (daemon → app). Events never have a `type` key.
public enum ControlMessage: Codable, Sendable, Equatable {
    case selection(CaptureSelection)
    case status(CaptureStatus)

    private enum CodingKeys: String, CodingKey { case type, selection, status }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        switch try c.decode(String.self, forKey: .type) {
        case "selection": self = .selection(try c.decode(CaptureSelection.self, forKey: .selection))
        case "status": self = .status(try c.decode(CaptureStatus.self, forKey: .status))
        default: throw DecodingError.dataCorruptedError(forKey: .type, in: c, debugDescription: "unknown message")
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .selection(let s): try c.encode("selection", forKey: .type); try c.encode(s, forKey: .selection)
        case .status(let s): try c.encode("status", forKey: .type); try c.encode(s, forKey: .status)
        }
    }

    /// Whether a received line is a control message rather than an event.
    public static func looksLikeControl(_ line: Data) -> Bool {
        line.range(of: Data("\"type\":".utf8)) != nil
    }
}
