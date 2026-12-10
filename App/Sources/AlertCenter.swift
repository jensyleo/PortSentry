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
    let themes: BannerThemeStore
    private let delivery: BannerDelivery
    private let dispatcher: NotificationDispatcher

    init() {
        appearance = BannerAppearanceStore(keyPrefix: "PortSentry.Appearance")
        themes = BannerThemeStore(key: "PortSentry.Appearance.Themes")
        delivery = BannerDelivery(appearance: appearance.appearance)
        dispatcher = NotificationDispatcher(
            // Repeat suppression is handled by the notification rules (cooldown).
            pipeline: [],
            delivery: delivery
        )
        observeAppearance()
    }

    /// Presents one alert. Returns nothing: suppression (duplicates, quiet
    /// hours) is the pipeline's decision.
    func show(title: String, body: String, subject: String, severity: Severity) {
        let event = NotificationEvent(
            name: "InboundConnection",
            subject: subject,
            category: Self.category,
            title: title,
            body: body,
            icon: .symbol(severity >= .warning ? "exclamationmark.shield" : "shield.lefthalf.filled"),
            iconBadge: severity >= .warning ? .warning : nil,
            priority: severity >= .warning ? .high : .normal
        )
        Task { await dispatcher.fire(event) }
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
