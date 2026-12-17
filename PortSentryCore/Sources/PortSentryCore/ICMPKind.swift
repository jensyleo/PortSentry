import Foundation

/// The families of ICMP / ICMPv6 message PortSentry can report. Each can be switched
/// on or off in Settings. The helper reports every message; the app filters.
public enum ICMPKind: String, CaseIterable, Sendable, Codable, Identifiable {
    case echoRequest, echoReply, timestampRequest, informationRequest, addressMaskRequest
    case destinationUnreachable, timeExceeded, redirect, routerDiscovery, neighborDiscovery
    case other

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .echoRequest:            return "Echo request (ping)"
        case .echoReply:              return "Echo reply"
        case .timestampRequest:       return "Timestamp request"
        case .informationRequest:     return "Information request"
        case .addressMaskRequest:     return "Address mask request"
        case .destinationUnreachable: return "Destination unreachable"
        case .timeExceeded:           return "Time exceeded"
        case .redirect:               return "Redirect"
        case .routerDiscovery:        return "Router discovery"
        case .neighborDiscovery:      return "Neighbor discovery (IPv6)"
        case .other:                  return "Any other type"
        }
    }

    public var summary: String {
        switch self {
        case .echoRequest:            return "Someone pings this Mac."
        case .echoReply:              return "An answer to a ping this Mac sent."
        case .timestampRequest:       return "Asks for this Mac's clock; macOS does not answer it."
        case .informationRequest:     return "Obsolete request, only used by scanners."
        case .addressMaskRequest:     return "Asks for the subnet mask; macOS does not answer it."
        case .destinationUnreachable: return "A host or router says a packet could not be delivered."
        case .timeExceeded:           return "A packet's lifetime ran out on the way (traceroute)."
        case .redirect:               return "A router suggests another route; also an attack vector."
        case .routerDiscovery:        return "Routers announcing or being asked for."
        case .neighborDiscovery:      return "IPv6 address resolution; very chatty on a normal network."
        case .other:                  return "Every ICMP type not listed above."
        }
    }

    /// The ICMP type numbers the kind covers, for the settings list.
    public var typeNumbers: String {
        switch self {
        case .echoRequest:            return "type 8 · IPv6 128"
        case .echoReply:              return "type 0 · IPv6 129"
        case .timestampRequest:       return "type 13"
        case .informationRequest:     return "type 15"
        case .addressMaskRequest:     return "type 17"
        case .destinationUnreachable: return "type 3 · IPv6 1"
        case .timeExceeded:           return "type 11 · IPv6 3"
        case .redirect:               return "type 5 · IPv6 137"
        case .routerDiscovery:        return "types 9, 10 · IPv6 133, 134"
        case .neighborDiscovery:      return "IPv6 135, 136"
        case .other:                  return "every other type"
        }
    }

    /// Requests aimed at this Mac are on by default; replies, errors and chatter are not.
    public var defaultEnabled: Bool { expectsReply }

    /// Requests that this Mac may answer: they wait for the answer (or its absence) to
    /// get a state. The other kinds are informational and reported at once.
    public var expectsReply: Bool {
        switch self {
        case .echoRequest, .timestampRequest, .informationRequest, .addressMaskRequest: return true
        default: return false
        }
    }

    public static let defaultEnabledSet: Set<ICMPKind> = Set(allCases.filter(\.defaultEnabled))

    // MARK: Packet type ↔ kind ↔ detail text

    public static func classify(type: UInt8, v6: Bool) -> ICMPKind {
        if v6 {
            switch type {
            case 128: return .echoRequest
            case 129: return .echoReply
            case 1:   return .destinationUnreachable
            case 3:   return .timeExceeded
            case 137: return .redirect
            case 133, 134: return .routerDiscovery
            case 135, 136: return .neighborDiscovery
            default:  return .other
            }
        }
        switch type {
        case 8:  return .echoRequest
        case 0:  return .echoReply
        case 13: return .timestampRequest
        case 15: return .informationRequest
        case 17: return .addressMaskRequest
        case 3:  return .destinationUnreachable
        case 11: return .timeExceeded
        case 5:  return .redirect
        case 9, 10: return .routerDiscovery
        default: return .other
        }
    }

    /// Text stored as the event detail, e.g. `ICMP echo request (ping)`.
    public static func detail(type: UInt8, v6: Bool) -> String {
        let prefix = v6 ? "ICMPv6" : "ICMP"
        if v6 {
            switch type {
            case 128: return "\(prefix) echo request (ping)"
            case 129: return "\(prefix) echo reply"
            case 1:   return "\(prefix) destination unreachable"
            case 2:   return "\(prefix) packet too big"
            case 3:   return "\(prefix) time exceeded"
            case 133: return "\(prefix) router solicitation"
            case 134: return "\(prefix) router advertisement"
            case 135: return "\(prefix) neighbor solicitation"
            case 136: return "\(prefix) neighbor advertisement"
            case 137: return "\(prefix) redirect"
            default:  return "\(prefix) type \(type)"
            }
        }
        switch type {
        case 0:  return "\(prefix) echo reply"
        case 3:  return "\(prefix) destination unreachable"
        case 5:  return "\(prefix) redirect"
        case 8:  return "\(prefix) echo request (ping)"
        case 9:  return "\(prefix) router advertisement"
        case 10: return "\(prefix) router solicitation"
        case 11: return "\(prefix) time exceeded"
        case 13: return "\(prefix) timestamp request"
        case 15: return "\(prefix) information request"
        case 17: return "\(prefix) address mask request"
        default: return "\(prefix) type \(type)"
        }
    }

    private static let byDetail: [String: ICMPKind] = {
        var map: [String: ICMPKind] = [:]
        for v6 in [false, true] {
            for type in 0...255 {
                let t = UInt8(type)
                map[detail(type: t, v6: v6)] = classify(type: t, v6: v6)
            }
        }
        return map
    }()

    private static let typeByDetail: [String: Int] = {
        var map: [String: Int] = [:]
        for v6 in [false, true] {
            for type in 0...255 { map[detail(type: UInt8(type), v6: v6)] = type }
        }
        return map
    }()

    /// The ICMP type number of an event, from its stored detail (`nil` if it is not ICMP text).
    public static func typeNumber(of detail: String?) -> Int? {
        detail.flatMap { typeByDetail[$0] }
    }

    /// The kind of an ICMP event, from its stored detail. Unknown text is `.other`.
    public static func of(detail: String?) -> ICMPKind {
        detail.flatMap { byDetail[$0] } ?? .other
    }
}
