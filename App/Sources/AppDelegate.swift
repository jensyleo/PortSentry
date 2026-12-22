import AppKit
import SwiftUI

/// Manages Dock / menu-bar visibility and window lifecycle:
/// the app can live in the Dock, the menu bar, or both; closing the window (⌘W)
/// hides the app (in menu-bar mode it also drops the Dock icon and its menu
/// bar), and it is shown again from the Dock icon, the menu-bar item or by
/// re-launching.
@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {

    let model = AppModel()

    private var statusItem: NSStatusItem?
    private var mainWindowShown = false

    private static let showNotification = Notification.Name("com.jensyleo.portsentry.show")

    // MARK: - Lifecycle

    func applicationDidFinishLaunching(_ notification: Notification) {
        // Single instance: if another copy is already running, focus it and quit.
        let me = NSRunningApplication.current
        let others = NSRunningApplication
            .runningApplications(withBundleIdentifier: Bundle.main.bundleIdentifier ?? "")
            .filter { $0.processIdentifier != me.processIdentifier }
        if let existing = others.first {
            existing.activate(options: [.activateAllWindows])
            // Ask the existing instance to reveal its window (important in
            // no-icon / menu-bar mode where there's no Dock icon to click).
            DistributedNotificationCenter.default().postNotificationName(
                Self.showNotification, object: nil, userInfo: nil, deliverImmediately: true)
            exit(0)
        }

        DistributedNotificationCenter.default().addObserver(
            self, selector: #selector(showFromOtherInstance),
            name: Self.showNotification, object: nil)

        NotificationCenter.default.addObserver(
            self, selector: #selector(mainWindowWillClose(_:)),
            name: NSWindow.willCloseNotification, object: nil)

        WindowBridge.model = model
        model.iconModeChanged = { [weak self] mode in self?.apply(mode) }
        // Silent launch: no window. Icons only (per the chosen mode); monitoring
        // resumes in the background.
        mainWindowShown = false
        apply(model.iconMode)
        if model.iconMode.retreatsOnClose { NSApp.setActivationPolicy(.accessory) }
        Task { await model.bootstrap() }
        // Launched into the regular policy while already active: the menu bar can ignore
        // clicks until the app has really been re-activated.
        if NSApp.activationPolicy() == .regular { activateReliably() }
        // The SwiftUI window is created at launch; keep it invisible (and out
        // of the way) until the user asks for it.
        hideLaunchWindow()
    }

    /// Keep running when the window is closed (background monitor).
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

    /// Re-launching the app (Dock/Finder/Launchpad) shows the window again.
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showMainWindow()
        return true
    }

    // MARK: - Icon visibility

    private func apply(_ mode: IconMode) {
        switch mode {
        case .dock:
            NSApp.setActivationPolicy(.regular)
            removeStatusItem()
        case .both:
            NSApp.setActivationPolicy(.regular)
            installStatusItem()
        case .menuBar:
            // Keep the menu while a window is on screen; otherwise go background.
            NSApp.setActivationPolicy(mainWindowShown ? .regular : .accessory)
            installStatusItem()
        case .noIcon:
            // No Dock, no status item. Only reachable by re-launching the app.
            NSApp.setActivationPolicy(mainWindowShown ? .regular : .accessory)
            removeStatusItem()
        }
    }

    private func installStatusItem() {
        guard statusItem == nil else { return }
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        // The app's own icon (not a generic symbol) so the item is easy to find
        // among other menu-bar glyphs.
        let image = (NSApp.applicationIconImage.copy() as? NSImage) ?? NSImage()
        image.size = NSSize(width: 18, height: 18)
        image.isTemplate = false
        image.accessibilityDescription = "Port Sentry"
        item.button?.image = image
        let menu = NSMenu()
        menu.delegate = self
        item.menu = menu
        statusItem = item
    }

    private func removeStatusItem() {
        if let item = statusItem {
            NSStatusBar.system.removeStatusItem(item)
            statusItem = nil
        }
    }

    // MARK: - Window

    /// Becomes the active app even right after leaving the background (accessory) mode.
    /// macOS ignores an activation requested in the same turn as the switch to the regular
    /// policy: the app's menu bar then appears but belongs to a non-active app, so its
    /// menus do not open. Asking again a moment later, until it is active, fixes that.
    private func activateReliably() {
        func bringForward() {
            NSApp.activate(ignoringOtherApps: true)
            NSRunningApplication.current.activate(options: [.activateAllWindows])
            if let window = NSApp.windows.first(where: { $0.title == "Port Sentry" }), window.isVisible {
                window.makeKeyAndOrderFront(nil)
            }
        }
        // Coming back from the background the system can consider the app active while
        // its menu bar ignores clicks (⌘Tab away and back cured it). Reproduce that
        // cycle: drop the focus for an instant, then take it back.
        let cameFromBackground = !NSApp.isActive || NSApp.isHidden || mainWindow?.isKeyWindow != true
        guard cameFromBackground else { bringForward(); return }
        // The Dock has no windows, so nothing gets raised while it holds the focus.
        if let dock = NSRunningApplication.runningApplications(
            withBundleIdentifier: "com.apple.dock").first {
            dock.activate()
        } else {
            NSApp.deactivate()
        }
        Task { @MainActor in
            // After deactivating, "inactive" is true, so polling until it is active again is valid.
            for _ in 0..<20 {
                try? await Task.sleep(for: .milliseconds(100))
                bringForward()
                if NSApp.isActive { break }
            }
            try? await Task.sleep(for: .milliseconds(200))
            bringForward()
        }
    }

    private var mainWindow: NSWindow? {
        NSApp.windows.first { $0.title == "Port Sentry" }
    }

    /// Silent launch: hide the main window as soon as SwiftUI creates it
    /// (polled for ~2 s, so it works however late the window appears).
    private func hideLaunchWindow() {
        Task { @MainActor [weak self] in
            for _ in 0..<100 {
                guard let self, !self.mainWindowShown else { return }
                if let window = self.mainWindow {
                    window.alphaValue = 0
                    window.orderOut(nil)
                    return
                }
                try? await Task.sleep(for: .milliseconds(20))
            }
        }
    }

    func showMainWindow() {
        mainWindowShown = true
        NSApp.setActivationPolicy(.regular)   // so the window has focus and a menu
        NSApp.unhide(nil)
        activateReliably()
        if let window = mainWindow {
            window.alphaValue = 1
            window.makeKeyAndOrderFront(nil)
        } else {
            model.openMainWindow?()           // window was released: recreate it
        }
    }

    /// The window is closing → retreat to the background (menu-bar mode drops the
    /// Dock icon and the app's menu bar, leaving only the status item).
    @objc private func mainWindowWillClose(_ note: Notification) {
        guard let window = note.object as? NSWindow, window.title == "Port Sentry" else { return }
        mainWindowShown = false
        // ⌘W / the red button always hides the app. Menu-bar and no-icon modes
        // also drop the Dock icon and the app's own menu bar; Dock modes keep
        // the Dock icon, and clicking it brings the window back.
        let retreat = model.iconMode.retreatsOnClose
        DispatchQueue.main.async {
            if retreat { NSApp.setActivationPolicy(.accessory) }
            NSApp.hide(nil)
        }
    }

    // MARK: - Status-bar menu (rebuilt on open so titles stay current)

    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.removeAllItems()
        add(to: menu, "Show Port Sentry", #selector(menuShow))
        add(to: menu, model.isRunning ? "Stop" : "Start", #selector(menuToggle))
        add(to: menu, "Send a Test Notification", #selector(menuTestNotification))
        menu.addItem(.separator())
        add(to: menu, model.helperInstalled ? "Uninstall Helper…" : "Install Helper…",
            #selector(menuHelper))
        add(to: menu, "Settings…", #selector(menuSettings), key: ",")
        menu.addItem(.separator())
        add(to: menu, "About Port Sentry", #selector(menuAbout))
        add(to: menu, "Port Sentry Help", #selector(menuHelp), key: "?")
        menu.addItem(.separator())
        add(to: menu, "Uninstall…", #selector(menuUninstallApp))
        add(to: menu, "Quit Port Sentry", #selector(menuQuit), key: "q")
    }

    private func add(to menu: NSMenu, _ title: String, _ action: Selector, key: String = "") {
        let item = NSMenuItem(title: title, action: action, keyEquivalent: key)
        item.target = self
        menu.addItem(item)
    }

    @objc private func showFromOtherInstance() {
        DispatchQueue.main.async { [weak self] in self?.showMainWindow() }
    }

    @objc private func menuShow() { showMainWindow() }
    @objc private func menuToggle() { model.toggle() }
    @objc private func menuHelper() {
        model.helperInstalled ? model.uninstallHelper() : model.installHelper()
    }
    @objc private func menuSettings() {
        NSApp.setActivationPolicy(.regular)
        activateReliably()
        if let open = model.openSettingsWindow {
            open()
        } else {
            NSApp.sendAction(Selector(("showSettingsWindow:")), to: nil, from: nil)
        }
    }
    @objc private func menuTestNotification() { model.sendTestNotification() }
    @objc private func menuAbout() { openAuxiliary("about") }
    @objc private func menuHelp() { openAuxiliary("help") }
    private func openAuxiliary(_ id: String) {
        NSApp.setActivationPolicy(.regular)
        activateReliably()
        model.openAuxiliaryWindow?(id)
    }
    @objc private func menuUninstallApp() {
        showMainWindow()
        Uninstaller.chooseAndUninstall(model: model)
    }
    @objc private func menuQuit() { NSApp.terminate(nil) }
}
