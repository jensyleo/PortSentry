import Foundation

/// Exports events to CSV or JSON.
public enum EventExporter {

    public static func csv(_ events: [IncomingEvent]) -> String {
        let header = "timestamp,direction,protocol,tcp_flags,interface,src_ip,src_port,dst_ip,dst_port,service,hostname,process,pid,user,ip_category,state,action,severity,source,detail"
        let formatter = ISO8601DateFormatter()
        let rows = events.map { e -> String in
            let fields: [String] = [
                formatter.string(from: e.timestamp),
                e.direction.rawValue,
                e.proto.rawValue,
                e.tcpFlags ?? "",
                e.interface ?? "",
                e.srcIP,
                String(e.srcPort),
                e.dstIP,
                String(e.dstPort),
                e.service ?? "",
                e.hostname ?? "",
                e.processName ?? "",
                e.pid.map(String.init) ?? "",
                e.user ?? "",
                e.ipCategory ?? "",
                e.action.rawValue,
                e.decision.rawValue,
                e.severity.label,
                e.source.rawValue,
                e.detail ?? ""
            ]
            return fields.map(escapeCSV).joined(separator: ",")
        }
        return ([header] + rows).joined(separator: "\n")
    }

    public static func json(_ events: [IncomingEvent]) throws -> Data {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        return try encoder.encode(events)
    }

    /// Quotes a field and neutralizes spreadsheet formula injection (CWE-1236):
    /// hostnames (reverse-DNS) and process names are attacker-influenceable, and
    /// a value starting with `=`, `+`, `-`, `@`, tab or CR would be evaluated as
    /// a formula when the CSV is opened in Excel/Numbers.
    static func escapeCSV(_ raw: String) -> String {
        var value = raw
        if let first = value.unicodeScalars.first, "=+-@\t\r".unicodeScalars.contains(first) {
            value = "'" + value
        }
        guard value.contains(",") || value.contains("\"") || value.contains("\n") else { return value }
        return "\"" + value.replacingOccurrences(of: "\"", with: "\"\"") + "\""
    }
}
