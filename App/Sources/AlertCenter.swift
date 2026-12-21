import Foundation
import Observation
import SignalCore
import PortSentryCore

/// How an inbound-connection alert is presented.
enum AlertStyle: String, CaseIterable, Sendable {
    /// Self-drawn floating banners (SignalCore): configurable corner, size,
    /// material, lifetime, sound and quiet hours; no system permission needed.
    case banner
    /// macOS's own Notification Center banners.
    case system

    var label: String {
        switch self {
        case .banner: return "On-screen banner"
        case .system: return "System notification"
        }
    }
}

/// Owns the SignalCore pieces used to present alerts as self-drawn banners:
/// the dispatcher (middleware pipeline), the banner channel, and the
/// appearance/theme stores edited from Settings ▸ Appearance.
@MainActor
final class AlertCenter {
    static let category = NotificationCategory("Inbound")

    let appearance: BannerAppearanceStore
    /// What was shown, readable afterwards (Settings ▸ History).
    let history = NotificationHistoryStore()
    let themes: BannerThemeStore
    /// Icons chosen per kind of notice (Settings ▸ Notifications).
    let iconOverrides: IconOverrideStore
    private let iconMiddleware: IconOverrideMiddleware
    private let delivery: BannerDelivery
    private let dispatcher: NotificationDispatcher

    init() {
        appearance = BannerAppearanceStore(keyPrefix: "PortSentry.Appearance")
        themes = BannerThemeStore(key: "PortSentry.Appearance.Themes")
        iconOverrides = IconOverrideStore(keyPrefix: "PortSentry.IconOverride")
        iconMiddleware = IconOverrideMiddleware(overrides: iconOverrides.overrides)
        delivery = BannerDelivery(appearance: appearance.appearance)
        dispatcher = NotificationDispatcher(
            // Repeat suppression is handled by the notification rules (cooldown);
            // the only stage here applies the icon chosen for each kind of notice.
            pipeline: [iconMiddleware,
                       // Last, so it records what a person was actually shown.
                       HistoryHookMiddleware { [history] event, context in
                           Task { @MainActor in history.record(event, at: context.firedAt) }
                       }],
            delivery: delivery
        )
        applyFirstRunSeverityStyles()
        observeAppearance()
        observeIcons()
    }

    /// Out of the box, warnings and critical alerts must not pass unnoticed: an orange or red
    /// outline and a sound of their own, and critical ones stay until closed. Applied once;
    /// afterwards Settings ▸ Appearance ▸ Banner styles owns them (Reset there restores the
    /// plain look, which is then the user's choice).
    private func applyFirstRunSeverityStyles() {
        let key = "PortSentry.Appearance.severityDefaultsApplied"
        guard !UserDefaults.standard.bool(forKey: key) else { return }
        UserDefaults.standard.set(true, forKey: key)
        guard appearance.appearance.severityStyles.isEmpty else { return }
        appearance.appearance.severityStyles = [
            .attention: BannerSeverityStyle(accent: [0.95, 0.6, 0.1], sound: .sosumi),
            .critical: BannerSeverityStyle(accent: [0.85, 0.15, 0.15], sound: .basso, staysUntilDismissed: true),
        ]
    }

    /// Presents one alert. Returns nothing: suppression (duplicates, quiet
    /// hours) is the pipeline's decision.
    func show(title: String, body: String, subject: String, kind: NotificationKind, accepted: Bool? = nil,
              proto: NetworkProtocol = .tcp, informational: Bool = false,
              emphasis: IconBadge? = nil, onInteraction: NotificationInteractionHandler? = nil) {
        Task { await dispatcher.fire(Self.notice(title: title, body: body, subject: subject, kind: kind,
                                                 accepted: accepted, proto: proto, informational: informational,
                                                 emphasis: emphasis, onInteraction: onInteraction)) }
    }

    /// `accepted`: whether something was listening on the targeted port. It picks the
    /// TCP artwork that already paints that state (check / cross), so no extra badge.
    static func notice(title: String, body: String, subject: String, kind: NotificationKind,
                       accepted: Bool? = nil, proto: NetworkProtocol = .tcp,
                       informational: Bool = false, emphasis: IconBadge? = nil,
                       onInteraction: NotificationInteractionHandler? = nil) -> NotificationEvent {
        var icon: NotificationIcon = .symbol(kind.defaultSymbol)
        var badge = kind.badge
        if let accepted, let data = NotificationKind.artworkData(accepted: accepted, proto: proto, informational: informational) {
            icon = .imageData(data)
        }
        // The artwork already paints the state, so no mark is drawn on it (showsIconBadge is
        // off); the badge still tells the banner how serious the news is, which drives the
        // per-severity outline, sound and "stay until closed" set in Settings ▸ Appearance.
        badge = emphasis ?? badge
        return NotificationEvent(
            name: kind.rawValue,
            subject: subject,
            category: category,
            title: title,
            body: body,
            icon: icon,
            iconBadge: badge,
            priority: kind == .scanProbe || emphasis == .critical ? .high : .normal,
            onInteraction: onInteraction
        )
    }

    /// Examples for the Appearance tab's theme preview: what this app really sends.
    static let appearanceSamples: [NotificationEvent] = [
        notice(title: "Inbound TCP · SSH (22)",
               body: "Source IP: 203.0.113.45\nDestination port: 22\nService: SSH\nTCP flags: SYN",
               subject: "sample", kind: .connection, accepted: true),
        notice(title: "Inbound TCP · HTTPS (443)",
               body: "Source IP: 198.51.100.7\nDestination port: 443\n+3 repeats of this connection",
               subject: "sample", kind: .connection, accepted: false),
        notice(title: "Inbound UDP · DNS (53)",
               body: "Source IP: 198.51.100.20\nDestination port: 53\nService: DNS",
               subject: "sample", kind: .connection, accepted: true, proto: .udp),
        notice(title: "Inbound ICMP · ICMP echo request (ping)",
               body: "Source IP: 203.0.113.12\nState: No response",
               subject: "sample", kind: .connection, accepted: false, proto: .icmp),
        notice(title: "Inbound TCP · Port 23",
               body: "Source IP: 203.0.113.99\nTCP flags: NONE\nScan probe: NULL scan (no flags)",
               subject: "sample", kind: .scanProbe, accepted: false),
    ]

    /// Keeps the icon stage in step with the choices made in Settings.
    private func observeIcons() {
        withObservationTracking {
            let overrides = iconOverrides.overrides
            Task { await iconMiddleware.update(overrides) }
        } onChange: { [weak self] in
            Task { @MainActor in self?.observeIcons() }
        }
    }

    /// Keeps the live banner channel in step with the appearance store.
    /// `@Observable` tracking is one-shot, so it re-arms itself on every change.
    private func observeAppearance() {
        withObservationTracking {
            delivery.appearance = appearance.appearance
        } onChange: { [weak self] in
            Task { @MainActor in self?.observeAppearance() }
        }
    }
}
