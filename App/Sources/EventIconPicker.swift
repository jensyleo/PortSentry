import AppKit
import SignalCore
import SwiftUI

/// Lets someone put their own icon on one notice. A menu rather than a separate screen:
/// the choice sits next to the notice it applies to, and the control is the icon itself.
struct EventIconPicker: View {
    let event: String
    let category: NotificationCategory
    /// What the notice looks like when nobody has chosen otherwise.
    let defaultImage: NSImage?
    let defaultSymbol: String
    @Bindable var store: IconOverrideStore

    @State private var isBrowsing = false
    private static let side: CGFloat = 32

    private var current: IconOverride? { store.override(for: event, in: category) }

    var body: some View {
        Menu {
            Button {
                store.setOverride(nil, for: event, in: category)
            } label: {
                Label("Use the Default", systemImage: current == nil ? "checkmark" : "arrow.uturn.backward")
            }
            Divider()
            ForEach(Self.suggestions, id: \.self) { symbol in
                Button {
                    store.setOverride(.symbol(symbol), for: event, in: category)
                } label: {
                    Label(Self.title(for: symbol), systemImage: symbol)
                }
            }
            Divider()
            Button("Browse Symbols…") { isBrowsing = true }
            Button("Choose an Image…") { CustomIconChooser.choose(for: event, in: category, store: store) }
        } label: {
            preview.frame(width: Self.side, height: Self.side)
        }
        .menuStyle(.borderlessButton)
        // The frame goes on the menu: the borderless style measures its label through AppKit,
        // which ignores a SwiftUI frame buried in the label.
        .frame(width: Self.side + 14, height: Self.side)
        .help(helpText)
        .popover(isPresented: $isBrowsing, arrowEdge: .bottom) {
            SFSymbolBrowser(
                currentSymbol: { () -> String? in if case .symbol(let name) = current { return name }; return nil }(),
                onChoose: { store.setOverride(.symbol($0), for: event, in: category); isBrowsing = false },
                onCancel: { isBrowsing = false })
        }
    }

    @ViewBuilder private var preview: some View {
        switch current {
        case .symbol(let name) where NSImage(systemSymbolName: name, accessibilityDescription: nil) != nil:
            Image(systemName: name).resizable().aspectRatio(contentMode: .fit).foregroundStyle(.secondary).padding(3)
        case .file(let path):
            Image(nsImage: NSImage(contentsOfFile: path)?.resized(toFit: Self.side)
                  ?? NSImage(systemSymbolName: "exclamationmark.triangle", accessibilityDescription: nil)?.resized(toFit: Self.side)
                  ?? NSImage(size: NSSize(width: Self.side, height: Self.side)))
        default:
            if let defaultImage {
                Image(nsImage: defaultImage.resized(toFit: Self.side))
            } else {
                Image(systemName: defaultSymbol).resizable().aspectRatio(contentMode: .fit).foregroundStyle(.secondary).padding(3)
            }
        }
    }

    private var helpText: String {
        switch current {
        case .symbol(let name): return "Icon: \(name)"
        case .file(let path):
            return NSImage(contentsOfFile: path) == nil
                ? "This image is missing — the default icon will be used instead"
                : "Icon: \((path as NSString).lastPathComponent)"
        default: return "This notification's own icon — click to choose a different one"
        }
    }

    private static let suggestions = [
        "bell.fill", "bolt.fill", "exclamationmark.triangle.fill", "checkmark.circle.fill",
        "xmark.octagon.fill", "star.fill", "flag.fill", "heart.fill",
        "eye.fill", "lock.fill", "wifi", "network",
    ]

    private static func title(for symbol: String) -> String {
        symbol.replacingOccurrences(of: ".fill", with: "").split(separator: ".").map(\.capitalized).joined(separator: " ")
    }
}

/// The picker's choices as buttons you can see: Custom picture, Symbol, Reset.
struct EventIconButtons: View {
    let event: String
    let category: NotificationCategory
    @Bindable var store: IconOverrideStore
    @State private var isBrowsing = false

    private var current: IconOverride? { store.override(for: event, in: category) }

    var body: some View {
        HStack(spacing: 6) {
            Button("Custom") { CustomIconChooser.choose(for: event, in: category, store: store) }
                .help("Use a picture from a file")
            Button("Symbol") { isBrowsing = true }
                .help("Browse the system's own symbols, or type one by name")
                .popover(isPresented: $isBrowsing, arrowEdge: .bottom) {
                    SFSymbolBrowser(
                        currentSymbol: { () -> String? in if case .symbol(let name) = current { return name }; return nil }(),
                        onChoose: { store.setOverride(.symbol($0), for: event, in: category); isBrowsing = false },
                        onCancel: { isBrowsing = false })
                }
            Button("Reset") { store.setOverride(nil, for: event, in: category) }
                .disabled(current == nil)
                .help("Back to this notification's own icon")
        }
        .controlSize(.small)
        .buttonStyle(.bordered)
    }
}
