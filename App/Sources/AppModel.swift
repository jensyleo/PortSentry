import Foundation
import AppKit
import Observation
import SwiftUI
import OSLog
import UserNotifications
import PortSentryCore
import SignalCore

/// Where the app icon is shown.
enum IconMode: String, CaseIterable, Sendable {
    case dock
    case menuBar
    case both
    case noIcon

    var label: String {
        switch self {
        case .dock:    return "Dock only"
        case .menuBar: return "Menu bar only"
        case .both:    return "Dock and menu bar"
        case .noIcon:  return "No icon"
        }
    }

    /// True when there is no persistent icon (no Dock), so closing the window
    /// must retreat the app to the background.
    var retreatsOnClose: Bool { self == .menuBar || self == .noIcon }
}

/// Observable app model. Lives on the `@MainActor`: it is the single boundary
/// where capture state becomes UI state.
@MainActor
@Observable
final class AppModel {

    private let logger = Logger(subsystem: "com.jensyleo.portsentry", category: "app")

    // UI state
    private(set) var events: [IncomingEvent] = []
    private(set) var isRunning = false
    /// Capture error message (e.g. missing privileges for /dev/bpf).
    private(set) var captureError: String?
    /// Where the helper says it is capturing (nil before it has said, or with an old helper).
    private(set) var captureStatus: CaptureStatus?
    /// Interfaces shown in Settings ▸ Capture: the ones that can be captured now, plus any
    /// the user chose that are not connected at the moment.
    private(set) var captureInterfaceRows: [CaptureInterface] = []
    private(set) var primaryInterface: String?

    // Helper installation state
    private(set) var helperBusy = false
    private(set) var helperMessage: String?
    /// Observed so the UI updates immediately when the helper is (un)installed.
    private(set) var helperInstalled = false
    /// Installed daemon differs from the one bundled with this app build.
    private(set) var helperOutdated = false

    /// Re-reads helper install/outdated state (call on appear / after changes).
    func refreshHelperInstalled() {
        helperInstalled = HelperInstaller.isInstalled
        helperOutdated = HelperInstaller.isOutdated
    }
    var config: MonitorConfiguration {
        didSet { persistConfig(); Task { await service?.update(config: config) } }
    }

    // Table filters
    var searchText: String = ""
    var minimumSeverity: Severity = .info

    /// Icon visibility (Dock / menu bar / both). Applied by the AppDelegate.
    var iconMode: IconMode {
        didSet {
            UserDefaults.standard.set(iconMode.rawValue, forKey: AppModel.iconModeKey)
            iconModeChanged?(iconMode)
        }
    }
    /// Notification body fields (order + enabled) for each module. Persisted.
    var notificationFields: [String: [NotificationFieldSetting]] {
        didSet { persistNotificationFields() }
    }

    func fields(for module: NoticeModule) -> [NotificationFieldSetting] {
        notificationFields[module.rawValue] ?? NotificationSettings.defaultFields(for: module)
    }

    /// How alerts are presented (self-drawn banner or macOS notification).
    var alertStyle: AlertStyle {
        didSet { UserDefaults.standard.set(alertStyle.rawValue, forKey: AppModel.alertStyleKey) }
    }
    /// SignalCore-backed banner channel (appearance, themes, quiet hours).
    let alerts = AlertCenter()

    /// Set by the AppDelegate to react to icon-mode changes at runtime.
    @ObservationIgnored var iconModeChanged: ((IconMode) -> Void)?
    /// Bridge to SwiftUI's openWindow, set by ContentView; lets the AppDelegate
    /// reopen the single main window after it was closed.
    @ObservationIgnored var openMainWindow: (() -> Void)?
    /// Set when a banner is clicked; the window selects that row.
    var focusedEventID: UUID?
    /// Bridge to SwiftUI's openSettings, so the menu-bar item can open Settings
    /// even when the app is in the background (no key window).
    @ObservationIgnored var openSettingsWindow: (() -> Void)?
    /// Bridge to SwiftUI's openWindow(id:) for the Help and About windows.
    @ObservationIgnored var openAuxiliaryWindow: ((String) -> Void)?

    private var service: MonitorService?
    private var store: EventStore?
    private var consumeTask: Task<Void, Never>?

    /// Max in-memory events for the table (the full history lives in SQLite).
    private let maxInMemory = 1000

    init() {
        self.config = AppModel.loadConfig() ?? .default
        let stored = UserDefaults.standard.string(forKey: AppModel.iconModeKey)
        self.iconMode = stored.flatMap(IconMode.init(rawValue:)) ?? .menuBar
        self.notificationFields = AppModel.loadNotificationFields()
        let style = UserDefaults.standard.string(forKey: AppModel.alertStyleKey)
        self.alertStyle = style.flatMap(AlertStyle.init(rawValue:)) ?? .banner
    }

    private static let alertStyleKey = "PortSentry.alertStyle"

    private static let iconModeKey = "PortSentry.iconMode"
    // v2: one list for everything (fields split into Source/Destination IP and port).
    // v3: one list per module.
    private static let notificationFieldsKey = "PortSentry.notificationFields.v2"
    private static let notificationFieldsKeyV3 = "PortSentry.notificationFields.v3"

    func resetNotificationFields(for module: NoticeModule) {
        notificationFields[module.rawValue] = NotificationSettings.defaultFields(for: module)
    }

    private func persistNotificationFields() {
        guard let data = try? JSONEncoder().encode(notificationFields) else { return }
        UserDefaults.standard.set(data, forKey: AppModel.notificationFieldsKeyV3)
    }

    private static func loadNotificationFields() -> [String: [NotificationFieldSetting]] {
        let defaults = UserDefaults.standard
        if let data = defaults.data(forKey: notificationFieldsKeyV3),
           let saved = try? JSONDecoder().decode([String: [NotificationFieldSetting]].self, from: data) {
            return Dictionary(uniqueKeysWithValues: NoticeModule.allCases.map {
                ($0.rawValue, NotificationSettings.normalized(saved[$0.rawValue] ?? [], for: $0))
            })
        }
        // First run of v3: every module starts from the list that used to be shared.
        let shared = defaults.data(forKey: notificationFieldsKey)
            .flatMap { try? JSONDecoder().decode([NotificationFieldSetting].self, from: $0) }
            ?? NotificationSettings.defaultFields
        return Dictionary(uniqueKeysWithValues: NoticeModule.allCases.map {
            ($0.rawValue, NotificationSettings.normalized(shared, for: $0))
        })
    }

    var filteredEvents: [IncomingEvent] {
        EventOrdering.forDisplay(events.filter { event in
            guard event.severity >= minimumSeverity else { return false }
            guard !searchText.isEmpty else { return true }
            let q = searchText.lowercased()
            return event.srcIP.lowercased().contains(q)
                || String(event.dstPort).contains(q)
                || event.action.rawValue.lowercased().contains(q)
        })
    }

    // MARK: - Lifecycle

    /// Whether the user wants monitoring on (remembered across launches, so the
    /// app resumes capturing silently in the background at startup).
    private static let monitoringWantedKey = "PortSentry.monitoringWanted"
    private var bootstrapped = false
    private var reconnectAttempts = 0
    private var lastStartedAt = Date()
    private var reconnectTask: Task<Void, Never>?

    func bootstrap() async {
        guard !bootstrapped else { return }
        bootstrapped = true
        refreshHelperInstalled()
        await requestNotificationPermission()
        do {
            let store = try EventStore()
            self.store = store
            self.events = (try? await store.recent(limit: maxInMemory)) ?? []
            let service = MonitorService(config: config, store: store)
            self.service = service
            await service.setStatusHandler { [weak self] status in
                Task { @MainActor in self?.captureStatus = status; self?.refreshCaptureInterfaces() }
            }
            refreshCaptureInterfaces()
        } catch {
            logger.error("Could not initialize the store: \(error.localizedDescription)")
        }
        // Resume monitoring without showing any window.
        let wanted = UserDefaults.standard.object(forKey: Self.monitoringWantedKey) as? Bool ?? true
        if wanted, helperInstalled { start() }
    }

    func refreshCaptureInterfaces() {
        primaryInterface = NetworkInterface.primaryName()
        var rows = CaptureInterface.candidates()
        for name in config.captureSelection.names where !rows.contains(where: { $0.name == name }) {
            rows.append(CaptureInterface(name: name, addresses: []))
        }
        if rows != captureInterfaceRows { captureInterfaceRows = rows }
    }

    func interfaceBinding(_ name: String) -> Binding<Bool> {
        Binding(
            get: { self.config.captureSelection.names.contains(name) },
            set: { on in
                var names = self.config.captureSelection.names.filter { $0 != name }
                if on { names.append(name) }
                self.config.captureSelection.names = names
            })
    }

    func captureState(of name: String) -> String {
        guard let status = captureStatus else { return isRunning ? "…" : "Stopped" }
        if status.capturing.contains(name) { return "Capturing" }
        if status.failed[name] != nil { return "Could not open" }
        switch config.captureSelection.mode {
        case .selected: return config.captureSelection.names.contains(name) ? "Waiting" : "Off"
        case .defaultRoute: return name == primaryInterface ? "Waiting" : "Off"
        case .automatic: return "Waiting"
        }
    }

    func captureStateColor(of name: String) -> Color {
        captureStatus?.capturing.contains(name) == true ? .green : .secondary
    }

    func start() {
        guard let service, !isRunning else { return }
        UserDefaults.standard.set(true, forKey: Self.monitoringWantedKey)
        isRunning = true
        lastStartedAt = Date()
        captureError = nil
        consumeTask = Task { [weak self] in
            let stream = await service.start()
            for await event in stream {
                self?.ingest(event)
            }
            // Stream ended. If we didn't stop it ourselves, the helper
            // connection dropped (daemon stopped / helper uninstalled).
            self?.onStreamEnded()
        }
    }

    /// Called when the event stream ends. If the user didn't stop monitoring,
    /// the helper connection was lost — reflect that in the UI.
    private func onStreamEnded() {
        guard isRunning else { return }   // a user-initiated stop already handled it
        isRunning = false
        // A connection that held for a while was healthy: its loss starts a fresh series
        // of reconnect attempts (otherwise a quiet network would exhaust them over a day).
        if Date().timeIntervalSince(lastStartedAt) > 60 { reconnectAttempts = 0 }
        refreshHelperInstalled()
        captureError = helperInstalled ? "The capture helper is not running." : nil
        // The helper is installed but the connection dropped (restart, stale
        // socket): reconnect on our own, a few times, with a short backoff.
        guard helperInstalled, reconnectAttempts < 5 else { return }
        reconnectAttempts += 1
        let delay = Double(reconnectAttempts) * 2
        reconnectTask?.cancel()
        reconnectTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(delay))
            guard !Task.isCancelled, let self, !self.isRunning else { return }
            self.consumeTask = nil
            await self.service?.stop()      // clear the service's "running" flag
            self.start()
        }
    }

    func stop() {
        guard isRunning else { return }
        UserDefaults.standard.set(false, forKey: Self.monitoringWantedKey)
        isRunning = false
        consumeTask?.cancel()
        consumeTask = nil
        Task { await service?.stop() }
    }

    func toggle() { isRunning ? stop() : start() }

    // MARK: - Helper install (GUI)

    func installHelper() {
        guard !helperBusy else { return }
        helperBusy = true
        helperMessage = nil
        Task {
            do {
                try await HelperInstaller.install()
                // Verify the daemon actually landed and came up.
                try? await Task.sleep(for: .milliseconds(900))
                refreshHelperInstalled()
                if helperInstalled {
                    helperMessage = "Helper ready."
                    captureError = nil
                    helperBusy = false
                    presentAlert("Capture helper ready",
                                 "Port Sentry can now capture inbound connections.")
                    // Reconnect cleanly (also picks up a freshly updated daemon).
                    stop()
                    start()
                } else {
                    helperBusy = false
                    let message = "The install command ran but the daemon was not found afterwards. "
                        + "Check /var/log/portsentryd.log."
                    helperMessage = message
                    presentAlert("Installation may have failed", message)
                }
            } catch let error as HelperInstaller.HelperError {
                helperBusy = false
                helperMessage = error.errorDescription
                if case .cancelled = error { return }   // user cancelled: no alert
                presentAlert("Helper installation failed", error.errorDescription ?? "Unknown error.")
            } catch {
                helperBusy = false
                helperMessage = error.localizedDescription
                presentAlert("Helper installation failed", error.localizedDescription)
            }
        }
    }

    func uninstallHelper() {
        guard !helperBusy else { return }
        helperBusy = true
        helperMessage = nil
        Task {
            do {
                stop()
                try await HelperInstaller.uninstall()
                refreshHelperInstalled()
                helperMessage = "Helper uninstalled."
                presentAlert("Capture helper removed", "The capture daemon has been uninstalled.")
            } catch let error as HelperInstaller.HelperError {
                helperMessage = error.errorDescription
                if case .cancelled = error {} else {
                    presentAlert("Uninstall failed", error.errorDescription ?? "Unknown error.")
                }
            } catch {
                helperMessage = error.localizedDescription
                presentAlert("Uninstall failed", error.localizedDescription)
            }
            helperBusy = false
        }
    }

    private func presentAlert(_ title: String, _ message: String) {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = message
        alert.addButton(withTitle: "OK")
        NSApp.activate(ignoringOtherApps: true)
        alert.runModal()
    }

    func clearHistory() {
        events.removeAll()
        Task { try? await store?.deleteAll() }
    }

    // MARK: - Export

    func exportCSV() -> String { EventExporter.csv(events) }
    func exportJSON() -> Data? { try? EventExporter.json(events) }

    // MARK: - Ingest

    private func ingest(_ event: IncomingEvent) {
        reconnectAttempts = 0
        events.insert(event, at: 0)
        if events.count > maxInMemory { events.removeLast(events.count - maxInMemory) }
        maybeNotify(event)
    }

    // MARK: - Notifications

    private func requestNotificationPermission() async {
        let center = UNUserNotificationCenter.current()
        _ = try? await center.requestAuthorization(options: [.alert, .sound])
    }

    /// Decides which events also raise a notification (rules + repeat cooldown
    /// + burst guard). Every event is recorded regardless.
    private var gate = NotificationGate()

    // Per-kind on/off switches (Settings ▸ Notifications).
    var enabledKinds: [String: Bool] = {
        UserDefaults.standard.dictionary(forKey: "PortSentry.enabledKinds") as? [String: Bool] ?? [:]
    }() {
        didSet { UserDefaults.standard.set(enabledKinds, forKey: "PortSentry.enabledKinds") }
    }

    /// Per-notification and per-module switches (Settings ▸ Notifications), keyed by
    /// `NoticeEvent` raw value or `module.<name>`.
    var enabledNotices: [String: Bool] = {
        UserDefaults.standard.dictionary(forKey: "PortSentry.enabledNotices") as? [String: Bool] ?? [:]
    }() {
        didSet { UserDefaults.standard.set(enabledNotices, forKey: "PortSentry.enabledNotices") }
    }

    func isEnabled(_ event: NoticeEvent) -> Bool {
        if let saved = enabledNotices[event.rawValue] { return saved }
        // Before per-notification switches there were two: scan probes and everything else.
        return enabledKinds[event.kind.rawValue] ?? true
    }
    func setEnabled(_ event: NoticeEvent, _ on: Bool) { enabledNotices[event.rawValue] = on }
    /// The preset that matches the current switches, or Custom.
    var noticeProfile: NoticeProfile {
        guard NoticeModule.allCases.allSatisfy({ isEnabled($0) }) else { return .custom }
        let on = Set(NoticeEvent.allCases.filter { isEnabled($0) })
        return [NoticeProfile.minimal, .recommended, .all].first { $0.events == on } ?? .custom
    }

    func applyProfile(_ profile: NoticeProfile) {
        guard let events = profile.events else { return }
        for module in NoticeModule.allCases { enabledNotices["module.\(module.rawValue)"] = true }
        for event in NoticeEvent.allCases { enabledNotices[event.rawValue] = events.contains(event) }
    }

    func isEnabled(_ module: NoticeModule) -> Bool { enabledNotices["module.\(module.rawValue)"] ?? true }
    func setEnabled(_ module: NoticeModule, _ on: Bool) { enabledNotices["module.\(module.rawValue)"] = on }

    /// Shows a real notice for a made-up event, exactly as a live one would look.
    /// Not stored, not counted by the rules, shown even if its kind is switched off.
    func previewNotification(_ event: IncomingEvent, notes: [String] = []) {
        present(event, notes: notes)
    }

    private func maybeNotify(_ event: IncomingEvent) {
        let notice = NoticeEvent.of(event)
        guard config.notificationsEnabled, isEnabled(notice.module), isEnabled(notice) else { return }
        let decision = gate.evaluate(event, rules: config.notificationRules)
        guard decision.shouldNotify else { return }

        var notes: [String] = []
        if decision.repeatsHeldBack > 0 {
            notes.append("+\(decision.repeatsHeldBack) repeat\(decision.repeatsHeldBack == 1 ? "" : "s") of this connection")
        }
        if decision.othersHeldBack > 0 {
            notes.append("+\(decision.othersHeldBack) other attempt\(decision.othersHeldBack == 1 ? "" : "s") not notified (see table)")
        }
        present(event, notes: notes)
    }

    /// Presents an alert in the chosen style (no cooldown — callers apply it).
    /// Icon state for a TCP, UDP or ICMP notice: the real answer when the helper reported
    /// one (accepted; rejected or silence not), otherwise the older approximation
    /// (something listens on the port).
    static func noticeAccepted(_ event: IncomingEvent) -> Bool? {
        switch event.action {
        case .accepted: return true
        case .rejected, .unanswered: return false
        default:
            // No answer recorded: ICMP has no port to listen on, so it counts as unanswered.
            return event.proto == .icmp ? false : event.processName != nil
        }
    }

    /// ICMP that only informs (errors, redirects, discovery chatter): nothing was asked of
    /// this Mac, so it gets the neutral icon rather than the red "no answer" one.
    static func noticeInformational(_ event: IncomingEvent) -> Bool {
        event.proto == .icmp && event.action == .attempt && !ICMPKind.of(detail: event.detail).expectsReply
    }

    /// How serious the news is, for the banner's per-severity style.
    static func noticeEmphasis(_ event: IncomingEvent) -> IconBadge? {
        switch event.severity {
        case .critical: return .critical
        case .warning: return .warning
        case .info: return NotificationKind.of(event) == .scanProbe ? .warning : NoticeEvent.of(event).emphasis
        }
    }

    /// Clicking a banner brings the window forward with that event selected.
    func reveal(_ event: IncomingEvent) {
        openMainWindow?()
        NSApp.activate(ignoringOtherApps: true)
        focusedEventID = event.id
    }

    private func present(_ event: IncomingEvent, notes: [String] = []) {
        switch alertStyle {
        case .banner:
            let title = "\(title(for: event)) · \(subtitle(for: event))"
            let subject = "\(event.srcIP)|\(event.dstPort)|\(event.proto.rawValue)"
            alerts.show(title: title, body: (bodyLines(for: event) + notes).joined(separator: "\n"), subject: subject, event: NoticeEvent.of(event),
                        emphasis: Self.noticeEmphasis(event),
                        onInteraction: { [weak self] interaction in
                            guard interaction == .clicked else { return }
                            Task { @MainActor in self?.reveal(event) }
                        })
        case .system:
            presentSystem(event, notes: notes)
        }
    }

    /// Sends a synthetic inbound event through the real presentation path so
    /// the chosen style/appearance can be previewed (never stored).
    func sendTestNotification() {
        present(IncomingEvent(
            srcIP: "203.0.113.45", srcPort: 51724, dstIP: "192.168.1.20", dstPort: 22,
            proto: .tcp, action: .attempt, severity: .info, source: .packetCapture,
            service: "SSH", hostname: "scanner.example.net", processName: "sshd",
            pid: 412, user: "root", ipCategory: "Public"
        ))
    }

    private func presentSystem(_ event: IncomingEvent, notes: [String] = []) {
        let content = UNMutableNotificationContent()
        content.title = title(for: event)
        content.subtitle = subtitle(for: event)
        content.body = (bodyLines(for: event) + notes).joined(separator: "\n")
        content.sound = nil

        let identifier = event.id.uuidString
        let request = UNNotificationRequest(
            identifier: identifier,
            content: content,
            trigger: nil
        )
        UNUserNotificationCenter.current().add(request)

        // Auto-dismiss after 5 s if the user doesn't interact with it (removes it
        // from Notification Center; interacting already removes it beforehand).
        Task {
            try? await Task.sleep(for: .seconds(5))
            UNUserNotificationCenter.current()
                .removeDeliveredNotifications(withIdentifiers: [identifier])
        }
    }

    // Title: just "Inbound TCP/UDP/ICMP".
    private func title(for event: IncomingEvent) -> String {
        "Inbound \(event.proto.rawValue)"
    }

    // Subtitle: destination service + port ("SSH (22)", else "Port 22"); for
    // ICMP (no port) the ICMP type.
    private func subtitle(for event: IncomingEvent) -> String {
        if event.proto == .icmp {
            return event.detail ?? "ICMP"
        }
        if let service = event.service {
            return "\(service) (\(event.dstPort))"
        }
        return "Port \(event.dstPort)"
    }

    /// Notification body built from the user's field configuration (order +
    /// enabled), one line per field. Redundant/empty fields are skipped.
    private func bodyLines(for event: IncomingEvent) -> [String] {
        var lines: [String] = []
        for setting in fields(for: NoticeEvent.of(event).module) where setting.enabled {
            if let line = line(for: setting.field, event: event) {
                lines.append(line)
            }
        }
        if let detail = event.detail { lines.append(detail) }
        return lines
    }

    /// Returns the "Label: value" line for a field, or nil to skip it (empty or
    /// redundant — e.g. Host equal to the source IP, or ports for ICMP).
    private func line(for field: NotificationField, event: IncomingEvent) -> String? {
        switch field {
        case .time:
            return "Time: \(event.timestamp.formatted(date: .omitted, time: .standard))"
        case .direction:
            return "Direction: \(event.direction.rawValue)"
        case .proto:
            return "Protocol: \(event.proto.rawValue)"
        case .sourceIP:
            return "Source IP: \(event.srcIP)"
        case .sourcePort:
            guard event.proto != .icmp, event.srcPort != 0 else { return nil }
            return "Source port: \(event.srcPort)"
        case .destinationIP:
            return "Destination IP: \(event.dstIP)"
        case .destinationPort:
            guard event.proto != .icmp, event.dstPort != 0 else { return nil }
            return "Destination port: \(event.dstPort)"
        case .host:
            // Hide when there is no reverse-DNS name (equals the source IP).
            guard let host = event.hostname, host != event.srcIP else { return nil }
            return "Host: \(host)"
        case .origin:
            guard let category = event.ipCategory else { return nil }
            return "Origin: \(category)"
        case .service:
            guard let service = event.service else { return nil }
            return "Service: \(service)"
        case .process:
            guard let name = event.processName else { return nil }
            var proc = "Process: \(name)"
            if let pid = event.pid { proc += " (pid \(pid))" }
            if let user = event.user { proc += " · \(user)" }
            return proc
        case .state:
            return "State: \(event.action.rawValue)"
        case .action:
            return "Action: \(event.decision.rawValue)"
        case .flags:
            guard let flags = event.tcpFlags else { return nil }
            return "TCP flags: \(flags)"
        case .interface:
            guard let name = event.interface else { return nil }
            return "Interface: \(InterfaceNames.label(for: name))"
        }
    }

    // MARK: - Config persistence

    private static let configKey = "PortSentry.config"

    private func persistConfig() {
        guard let data = try? JSONEncoder().encode(config) else { return }
        UserDefaults.standard.set(data, forKey: AppModel.configKey)
    }

    private static func loadConfig() -> MonitorConfiguration? {
        guard let data = UserDefaults.standard.data(forKey: configKey) else { return nil }
        return try? JSONDecoder().decode(MonitorConfiguration.self, from: data)
    }
}
