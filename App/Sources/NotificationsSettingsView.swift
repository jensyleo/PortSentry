import SwiftUI
import SignalCore
import PortSentryCore

/// Settings ▸ Notifications: what is announced, with which icon, and which
/// details each notice shows. Rules (how often) live in the Alerts tab and the
/// look of the banners in Appearance.
struct NotificationsSettingsView: View {
    @Environment(AppModel.self) private var model
    var onShowPreview: () -> Void = {}

    var body: some View {
        @Bindable var model = model
        Form {
            Section {
                ForEach(NotificationKind.allCases) { kind in
                    HStack(spacing: 12) {
                        SymbolIconPicker(
                            kind: kind,
                            store: model.alerts.iconOverrides
                        )
                        VStack(alignment: .leading, spacing: 2) {
                            Text(kind.title)
                            Text(kind.summary).font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Toggle("", isOn: Binding(
                            get: { model.isEnabled(kind) },
                            set: { model.setEnabled(kind, $0) }
                        ))
                        .labelsHidden()
                    }
                }
            } header: {
                Text("Notices")
            } footer: {
                Text("A switched-off notice is still recorded in the table; only the banner is skipped. Click an icon to choose another one.")
                    .font(.caption).foregroundStyle(.secondary)
            }

            Section {
                Button("Restore Default Icons") {
                    for kind in NotificationKind.allCases {
                        model.alerts.iconOverrides.setOverride(nil, for: kind.rawValue, in: AlertCenter.category)
                    }
                }
                .disabled(NotificationKind.allCases.allSatisfy {
                    model.alerts.iconOverrides.override(for: $0.rawValue, in: AlertCenter.category) == nil
                })
                Button("See them in Preview", action: onShowPreview)
            }

            Section("Details shown (drag to reorder)") {
                ForEach($model.notificationFields) { $setting in
                    Toggle(setting.field.label, isOn: $setting.enabled)
                }
                .onMove { indices, newOffset in
                    model.notificationFields.move(fromOffsets: indices, toOffset: newOffset)
                }
            }
            Section {
                Button("Reset details to defaults") { model.resetNotificationFields() }
                Text("The title always shows the protocol and service/port; the subtitle shows the source host or IP. Host is hidden when it equals the source IP, and empty fields are omitted.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
    }
}

/// The icon of one notice kind, as the button that changes it: a menu of
/// suggestions, a free SF Symbol name, and a way back to the default.
struct SymbolIconPicker: View {
    let kind: NotificationKind
    @Bindable var store: IconOverrideStore
    @State private var asking = false
    @State private var typed = ""

    private static let suggestions = [
        "shield.lefthalf.filled", "exclamationmark.shield", "bell.fill", "bolt.fill",
        "exclamationmark.triangle.fill", "network", "antenna.radiowaves.left.and.right",
        "eye.fill", "lock.fill", "flag.fill", "star.fill", "xmark.octagon.fill",
    ]

    private var current: IconOverride? { store.override(for: kind.rawValue, in: AlertCenter.category) }

    private var symbol: String {
        if case .symbol(let name)? = current, NSImage(systemSymbolName: name, accessibilityDescription: nil) != nil {
            return name
        }
        return kind.defaultSymbol
    }

    var body: some View {
        Menu {
            Button {
                store.setOverride(nil, for: kind.rawValue, in: AlertCenter.category)
            } label: {
                Label("Use the Default", systemImage: current == nil ? "checkmark" : "arrow.uturn.backward")
            }
            Divider()
            ForEach(Self.suggestions, id: \.self) { name in
                Button {
                    store.setOverride(.symbol(name), for: kind.rawValue, in: AlertCenter.category)
                } label: {
                    Label(name, systemImage: name)
                }
            }
            Divider()
            Button("Symbol by Name…") { typed = ""; asking = true }
        } label: {
            Group {
                if current == nil, let art = NotificationKind.artwork(accepted: kind == .connection) {
                    Image(nsImage: art).resizable().aspectRatio(contentMode: .fit)
                } else {
                    Image(systemName: symbol)
                        .resizable().aspectRatio(contentMode: .fit)
                        .foregroundStyle(kind == .scanProbe ? .orange : .accentColor)
                        .padding(3)
                }
            }
            .frame(width: 32, height: 32)
        }
        .menuStyle(.borderlessButton)
        .frame(width: 46, height: 32)
        .help("Click to choose this notice's icon")
        .popover(isPresented: $asking, arrowEdge: .bottom) {
            VStack(alignment: .leading, spacing: 8) {
                Text("SF Symbol name").font(.headline)
                TextField("e.g. shield.checkered", text: $typed)
                    .frame(width: 220)
                    .onSubmit(apply)
                HStack {
                    Spacer()
                    Button("Cancel") { asking = false }
                    Button("Choose", action: apply)
                        .keyboardShortcut(.defaultAction)
                        .disabled(NSImage(systemSymbolName: typed, accessibilityDescription: nil) == nil)
                }
            }
            .padding()
        }
    }

    private func apply() {
        guard NSImage(systemSymbolName: typed, accessibilityDescription: nil) != nil else { return }
        store.setOverride(.symbol(typed), for: kind.rawValue, in: AlertCenter.category)
        asking = false
    }
}
