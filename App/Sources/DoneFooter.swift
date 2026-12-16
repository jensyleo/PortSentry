import SwiftUI
import AppKit

/// A visible "Done" button (Return) plus Escape, both closing the window they are in
/// — alongside, not instead of, the red close button. Shared by Settings and About.
struct DoneFooter: View {
    var body: some View {
        VStack(spacing: 0) {
            Divider()
            HStack {
                Spacer()
                Button("Done") { Self.closeKeyWindow() }
                    .keyboardShortcut(.defaultAction)
            }
            .padding(12)
            // Escape does the same; hidden because there is only one action to offer.
            Button("Close") { Self.closeKeyWindow() }
                .keyboardShortcut(.cancelAction)
                .opacity(0)
                .frame(width: 0, height: 0)
        }
    }

    @MainActor private static func closeKeyWindow() {
        (NSApp.keyWindow ?? NSApp.mainWindow)?.close()
    }
}
