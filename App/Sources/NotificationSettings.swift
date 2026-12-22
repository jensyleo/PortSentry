import Foundation

/// A field that can appear in a notification body.
enum NotificationField: String, Codable, CaseIterable, Identifiable {
    case time
    case direction
    case proto
    case sourceIP
    case sourcePort
    case destinationIP
    case destinationPort
    case host
    case origin
    case service
    case process
    case state
    case action
    case flags
    case interface

    var id: String { rawValue }

    /// Whether a notification of this module can ever carry the field (no ports or process
    /// for ICMP, TCP flags only for TCP).
    func applies(to module: NoticeModule) -> Bool {
        switch self {
        case .flags: return module == .tcp || module == .detections
        case .sourcePort, .destinationPort, .service, .process: return module != .icmp
        default: return true
        }
    }

    var label: String {
        switch self {
        case .time:            return "Time"
        case .direction:       return "Direction"
        case .proto:           return "Protocol"
        case .sourceIP:        return "Source (IP)"
        case .sourcePort:      return "Source (port)"
        case .destinationIP:   return "Destination (IP)"
        case .destinationPort: return "Destination (port)"
        case .host:            return "Host (reverse DNS)"
        case .origin:          return "Origin (IP category)"
        case .service:         return "Service"
        case .process:         return "Process (name / PID / user)"
        case .state:           return "State"
        case .action:          return "Action"
        case .flags:           return "TCP flags"
        case .interface:       return "Interface (where it arrived)"
        }
    }
}

/// One row of the notification-fields configuration: a field plus whether it is
/// shown. The array order is the display order.
struct NotificationFieldSetting: Codable, Identifiable, Equatable {
    var field: NotificationField
    var enabled: Bool
    var id: String { field.rawValue }
}

enum NotificationSettings {

    /// Default order and enabled state (chosen by the user).
    static let defaultFields: [NotificationFieldSetting] = [
        .init(field: .sourceIP, enabled: true),
        .init(field: .interface, enabled: true),
        .init(field: .destinationPort, enabled: true),
        .init(field: .host, enabled: true),
        .init(field: .service, enabled: true),
        .init(field: .state, enabled: true),
        .init(field: .process, enabled: true),
        .init(field: .action, enabled: true),
        .init(field: .time, enabled: true),
        .init(field: .direction, enabled: true),
        .init(field: .origin, enabled: true),
        .init(field: .proto, enabled: true),
        .init(field: .destinationIP, enabled: true),
        .init(field: .sourcePort, enabled: true),
        .init(field: .flags, enabled: true),
    ]

    /// The default list for one module: the shared defaults, minus fields it never has.
    static func defaultFields(for module: NoticeModule) -> [NotificationFieldSetting] {
        defaultFields.filter { $0.field.applies(to: module) }
    }

    /// Merges saved settings with the fields a module can carry, so newly added fields
    /// appear (appended, disabled except Interface) and removed or inapplicable ones are dropped.
    static func normalized(_ saved: [NotificationFieldSetting], for module: NoticeModule) -> [NotificationFieldSetting] {
        var result = saved.filter { $0.field.applies(to: module) }
        let present = Set(result.map(\.field))
        for missing in NotificationField.allCases where missing.applies(to: module) && !present.contains(missing) {
            result.append(.init(field: missing, enabled: missing == .interface))
        }
        return result
    }
}
