import Foundation
import Observation
import SignalCore

/// One banner, as it was shown.
struct HistoryEntry: Identifiable, Codable, Sendable, Equatable {
    let id: UUID
    let title: String
    let body: String
    let at: Date

    /// Title and body on one line, for a table cell.
    var oneLine: String {
        let flat = body.replacingOccurrences(of: "\n", with: " — ").trimmingCharacters(in: .whitespaces)
        return flat.isEmpty ? title : "\(title) — \(flat)"
    }

    init(event: NotificationEvent, at: Date) {
        id = UUID(); title = event.title; body = event.body; self.at = at
    }
}

/// Remembers the banners that were shown, so what was missed can be read afterwards.
/// Icons are not stored; entries are pruned by age and capped by count.
@MainActor
@Observable
final class NotificationHistoryStore {
    private(set) var entries: [HistoryEntry] = []
    private let limit: Int
    @ObservationIgnored private let fileURL: URL?
    @ObservationIgnored private let defaults: UserDefaults
    @ObservationIgnored private var saveTask: Task<Void, Never>?
    private var revision = 0

    init(limit: Int = 2000, defaults: UserDefaults = .standard) {
        self.limit = limit
        self.defaults = defaults
        fileURL = Self.directory.map { $0.appending(path: "history.json") }
        defaults.register(defaults: [Self.enabledKey: true, Self.daysKey: 7.0])
        entries = load()
        pruneByAge()
    }

    /// Whether anything is written down. Switching it off also empties what is stored.
    var isEnabled: Bool {
        get { _ = revision; return defaults.bool(forKey: Self.enabledKey) }
        set { defaults.set(newValue, forKey: Self.enabledKey); revision += 1; if !newValue { clear() } }
    }

    var retentionDays: Double {
        get { _ = revision; return defaults.double(forKey: Self.daysKey) }
        set { defaults.set(newValue, forKey: Self.daysKey); revision += 1; pruneByAge() }
    }

    func record(_ event: NotificationEvent, at date: Date) {
        guard isEnabled else { return }
        entries.insert(HistoryEntry(event: event, at: date), at: 0)
        if entries.count > limit { entries.removeLast(entries.count - limit) }
        scheduleSave()
    }

    func pruneByAge() {
        guard retentionDays > 0 else { return }
        let cutoff = Date().addingTimeInterval(-retentionDays * 86_400)
        let kept = entries.filter { $0.at >= cutoff }
        guard kept.count != entries.count else { return }
        entries = kept
        scheduleSave()
    }

    func clear() { entries = []; scheduleSave() }

    private static let enabledKey = "PortSentry.History.Enabled"
    private static let daysKey = "PortSentry.History.RetentionDays"

    private static var directory: URL? {
        guard let base = try? FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                                      appropriateFor: nil, create: true) else { return nil }
        let dir = base.appending(path: "PortSentry")
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    /// Saves are coalesced: a scan can raise a dozen banners in a second.
    private func scheduleSave() {
        saveTask?.cancel()
        let snapshot = entries, url = fileURL
        saveTask = Task { [snapshot, url] in
            try? await Task.sleep(for: .seconds(2))
            guard !Task.isCancelled, let url, let data = try? JSONEncoder().encode(snapshot) else { return }
            try? data.write(to: url, options: .atomic)
        }
    }

    /// An unreadable or absent file means an empty history, never a failure to launch.
    private func load() -> [HistoryEntry] {
        guard let fileURL, let data = try? Data(contentsOf: fileURL),
              let decoded = try? JSONDecoder().decode([HistoryEntry].self, from: data) else { return [] }
        return Array(decoded.prefix(limit))
    }
}
