import Foundation
import SQLite3
import OSLog

/// Local event store backed by SQLite. It is an `actor`: all database access is
/// serialized, avoiding concurrency issues with the SQLite handle.
public actor EventStore {

    /// Wrapper around the SQLite handle. It closes in its own `deinit`
    /// (nonisolated), avoiding access to the actor's isolated state on teardown.
    private final class DBHandle: @unchecked Sendable {
        let raw: OpaquePointer?
        init(_ raw: OpaquePointer?) { self.raw = raw }
        deinit { if let raw { sqlite3_close(raw) } }
    }

    private let logger = Logger(subsystem: "com.jensyleo.portsentry", category: "store")
    private let handle: DBHandle
    private var db: OpaquePointer? { handle.raw }
    private let dbURL: URL

    /// SQLITE_TRANSIENT: tells SQLite to copy the bound strings.
    private static let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

    public init(url: URL? = nil) throws {
        if let url {
            self.dbURL = url
        } else {
            let support = try FileManager.default.url(
                for: .applicationSupportDirectory, in: .userDomainMask,
                appropriateFor: nil, create: true
            ).appendingPathComponent("PortSentry", isDirectory: true)
            try FileManager.default.createDirectory(at: support, withIntermediateDirectories: true)
            self.dbURL = support.appendingPathComponent("events.sqlite")
        }
        // Opened in init (touching isolated state is allowed here) via
        // `nonisolated static` helpers that receive the handle explicitly.
        var handle: OpaquePointer?
        guard sqlite3_open(dbURL.path, &handle) == SQLITE_OK else {
            throw StoreError.open(String(cString: sqlite3_errmsg(handle)))
        }
        try EventStore.exec(handle, "PRAGMA journal_mode = WAL;")
        try EventStore.exec(handle, """
            CREATE TABLE IF NOT EXISTS events (
                id TEXT PRIMARY KEY,
                timestamp REAL NOT NULL,
                src_ip TEXT NOT NULL,
                src_port INTEGER NOT NULL,
                dst_ip TEXT NOT NULL,
                dst_port INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                action TEXT NOT NULL,
                severity INTEGER NOT NULL,
                source TEXT NOT NULL,
                detail TEXT,
                direction TEXT,
                service TEXT,
                hostname TEXT,
                process_name TEXT,
                pid INTEGER,
                user TEXT,
                ip_category TEXT,
                decision TEXT,
                tcp_flags TEXT,
                interface TEXT
            );
        """)
        try EventStore.exec(handle, "CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp DESC);")
        // Best-effort migration for pre-existing tables (ignore "duplicate column").
        for column in [
            "direction TEXT", "service TEXT", "hostname TEXT", "process_name TEXT",
            "pid INTEGER", "user TEXT", "ip_category TEXT", "decision TEXT", "tcp_flags TEXT", "interface TEXT"
        ] {
            try? EventStore.exec(handle, "ALTER TABLE events ADD COLUMN \(column);")
        }
        self.handle = DBHandle(handle)
        logger.info("Database opened at \(self.dbURL.path)")
    }

    public var databasePath: String { dbURL.path }

    // MARK: - Write

    public func insert(_ event: IncomingEvent) throws {
        let sql = """
            INSERT OR REPLACE INTO events
            (id, timestamp, src_ip, src_port, dst_ip, dst_port, protocol, action, severity, source, detail,
             direction, service, hostname, process_name, pid, user, ip_category, decision, tcp_flags, interface)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?);
        """
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw StoreError.prepare(String(cString: sqlite3_errmsg(db)))
        }
        defer { sqlite3_finalize(stmt) }

        func bindText(_ index: Int32, _ value: String?) {
            if let value { sqlite3_bind_text(stmt, index, value, -1, Self.transient) }
            else { sqlite3_bind_null(stmt, index) }
        }

        sqlite3_bind_text(stmt, 1, event.id.uuidString, -1, Self.transient)
        sqlite3_bind_double(stmt, 2, event.timestamp.timeIntervalSince1970)
        sqlite3_bind_text(stmt, 3, event.srcIP, -1, Self.transient)
        sqlite3_bind_int(stmt, 4, Int32(event.srcPort))
        sqlite3_bind_text(stmt, 5, event.dstIP, -1, Self.transient)
        sqlite3_bind_int(stmt, 6, Int32(event.dstPort))
        sqlite3_bind_text(stmt, 7, event.proto.rawValue, -1, Self.transient)
        sqlite3_bind_text(stmt, 8, event.action.rawValue, -1, Self.transient)
        sqlite3_bind_int(stmt, 9, Int32(event.severity.rawValue))
        sqlite3_bind_text(stmt, 10, event.source.rawValue, -1, Self.transient)
        bindText(11, event.detail)
        bindText(12, event.direction.rawValue)
        bindText(13, event.service)
        bindText(14, event.hostname)
        bindText(15, event.processName)
        if let pid = event.pid { sqlite3_bind_int(stmt, 16, Int32(pid)) } else { sqlite3_bind_null(stmt, 16) }
        bindText(17, event.user)
        bindText(18, event.ipCategory)
        bindText(19, event.decision.rawValue)
        bindText(20, event.tcpFlags)
        bindText(21, event.interface)

        guard sqlite3_step(stmt) == SQLITE_DONE else {
            throw StoreError.step(String(cString: sqlite3_errmsg(db)))
        }
    }

    // MARK: - Read

    /// Returns the `limit` most recent events (descending by time).
    public func recent(limit: Int = 500) throws -> [IncomingEvent] {
        let sql = "SELECT id,timestamp,src_ip,src_port,dst_ip,dst_port,protocol,action,severity,source,detail,direction,service,hostname,process_name,pid,user,ip_category,decision,tcp_flags,interface FROM events ORDER BY timestamp DESC LIMIT ?;"
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw StoreError.prepare(String(cString: sqlite3_errmsg(db)))
        }
        defer { sqlite3_finalize(stmt) }
        sqlite3_bind_int(stmt, 1, Int32(limit))

        var results: [IncomingEvent] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            if let event = Self.row(stmt) { results.append(event) }
        }
        return results
    }

    public func deleteAll() throws {
        try EventStore.exec(db, "DELETE FROM events;")
    }

    public func count() throws -> Int {
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM events;", -1, &stmt, nil) == SQLITE_OK else {
            throw StoreError.prepare(String(cString: sqlite3_errmsg(db)))
        }
        defer { sqlite3_finalize(stmt) }
        return sqlite3_step(stmt) == SQLITE_ROW ? Int(sqlite3_column_int(stmt, 0)) : 0
    }

    // MARK: - Helpers

    private static func row(_ stmt: OpaquePointer?) -> IncomingEvent? {
        func text(_ i: Int32) -> String {
            guard let c = sqlite3_column_text(stmt, i) else { return "" }
            return String(cString: c)
        }
        func optText(_ i: Int32) -> String? {
            sqlite3_column_type(stmt, i) == SQLITE_NULL ? nil : text(i)
        }
        guard let id = UUID(uuidString: text(0)),
              let proto = NetworkProtocol(rawValue: text(6)),
              let action = EventAction(rawValue: text(7)),
              let severity = Severity(rawValue: Int(sqlite3_column_int(stmt, 8))),
              let source = EventSource(rawValue: text(9))
        else { return nil }

        let pid: Int? = sqlite3_column_type(stmt, 15) == SQLITE_NULL ? nil : Int(sqlite3_column_int(stmt, 15))
        let direction = TrafficDirection(rawValue: optText(11) ?? "") ?? .inbound
        let decision = Decision(rawValue: optText(18) ?? "") ?? .logged

        return IncomingEvent(
            id: id,
            timestamp: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 1)),
            srcIP: text(2),
            srcPort: Int(sqlite3_column_int(stmt, 3)),
            dstIP: text(4),
            dstPort: Int(sqlite3_column_int(stmt, 5)),
            proto: proto,
            action: action,
            severity: severity,
            source: source,
            detail: optText(10),
            direction: direction,
            service: optText(12),
            hostname: optText(13),
            processName: optText(14),
            pid: pid,
            user: optText(16),
            ipCategory: optText(17),
            decision: decision,
            tcpFlags: optText(19),
            interface: optText(20)
        )
    }

    private nonisolated static func exec(_ db: OpaquePointer?, _ sql: String) throws {
        var errmsg: UnsafeMutablePointer<CChar>?
        guard sqlite3_exec(db, sql, nil, nil, &errmsg) == SQLITE_OK else {
            let message = errmsg.map { String(cString: $0) } ?? "unknown"
            if let errmsg { sqlite3_free(errmsg) }
            throw StoreError.exec(message)
        }
    }

    public enum StoreError: Error, LocalizedError {
        case open(String), prepare(String), step(String), exec(String)
        public var errorDescription: String? {
            switch self {
            case .open(let m): return "SQLite open: \(m)"
            case .prepare(let m): return "SQLite prepare: \(m)"
            case .step(let m): return "SQLite step: \(m)"
            case .exec(let m): return "SQLite exec: \(m)"
            }
        }
    }
}
