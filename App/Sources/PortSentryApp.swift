import SwiftUI

@main
struct PortSentryApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate

    var body: some Scene {
        // A single unique window (not WindowGroup) so the app never opens more
        // than one.
        Window("Port Sentry", id: "main") {
            ContentView()
                .environment(appDelegate.model)
                .task { await appDelegate.model.bootstrap() }
                .frame(minWidth: 820, minHeight: 480)
        }
        .windowResizability(.contentMinSize)
        .commands {
            CommandGroup(replacing: .newItem) {}
            CommandGroup(replacing: .appInfo) {
                AboutMenuButton()
            }
            CommandGroup(replacing: .help) {
                HelpMenuButton()
            }
        }

        Settings {
            SettingsView()
                .environment(appDelegate.model)
        }

        // `Window` (not `WindowGroup`): a single, unique window — opening
        // Help again while one's already showing brings it forward instead
        // of spawning a second copy.
        Window("Port Sentry Help", id: "help") {
            HelpView()
        }
        .defaultSize(width: 860, height: 620)

        Window("About Port Sentry", id: "about") {
            AboutView()
        }
        .windowResizability(.contentSize)
    }
}

private struct AboutMenuButton: View {
    @Environment(\.openWindow) private var openWindow
    var body: some View {
        Button("About Port Sentry") { openWindow(id: "about") }
    }
}

private struct HelpMenuButton: View {
    @Environment(\.openWindow) private var openWindow
    var body: some View {
        Button("Port Sentry Help") { openWindow(id: "help") }
            .keyboardShortcut("?", modifiers: .command)
    }
}
