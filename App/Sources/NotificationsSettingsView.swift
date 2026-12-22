import AppKit
import SignalCore
import SwiftUI
import PortSentryCore

/// Settings ▸ Notifications: a list of modules (TCP, UDP, ICMP) beside the selected one's
/// settings, in two tabs — which notifications arrive and which details they carry, and
/// their icons. How often they arrive lives in Alerts, and how banners look in Appearance.
struct NotificationsSettingsView: View {
    @Environment(AppModel.self) private var model
    /// Owned by the settings window so another tab can send somebody here.
    @Binding var selection: String?
    @Binding var pane: String
    /// A notification to scroll to and flash when this tab is opened from Preview.
    @Binding var highlighted: String?
    var onShowPreview: () -> Void = {}

    var body: some View {
        VStack(spacing: 0) {
            ProfilePicker()
            splitView
        }
    }

    private var splitView: some View {
        HStack(spacing: 0) {
            List(NoticeModule.allCases, selection: $selection) { module in
                ModuleRow(module: module).tag(module.id)
            }
            .listStyle(.sidebar)
            .frame(width: 200)

            Divider()

            Group {
                if let module = NoticeModule.allCases.first(where: { $0.id == selection }) {
                    ModuleDetail(module: module, pane: $pane, highlighted: $highlighted, onShowPreview: onShowPreview)
                } else {
                    ContentUnavailableView("Choose a Module", systemImage: "sidebar.left",
                                           description: Text("Pick one on the left to choose which of its notifications arrive."))
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .task { if selection == nil { selection = NoticeModule.allCases.first?.id } }
    }
}

/// How much arrives, as one choice rather than a dozen checkboxes.
private struct ProfilePicker: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Profiles").font(.headline)
            Picker("", selection: Binding(get: { model.noticeProfile }, set: { model.applyProfile($0) })) {
                ForEach(NoticeProfile.allCases) { Text($0.label).tag($0) }
            }
            .pickerStyle(.radioGroup)
            .horizontalRadioGroupLayout()
            .labelsHidden()
            Text(model.noticeProfile.explanation)
                .font(.caption).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal)
        .padding(.vertical, 10)
        Divider()
    }
}

/// One module in the list: its picture, its name, and whether it notifies at all.
private struct ModuleRow: View {
    @Environment(AppModel.self) private var model
    let module: NoticeModule

    var body: some View {
        HStack(spacing: 8) {
            moduleImage
            Text(module.rawValue)
            Spacer()
            Toggle("", isOn: Binding(get: { model.isEnabled(module) }, set: { model.setEnabled(module, $0) }))
                .labelsHidden()
                .help("Switching this off silences every \(module.rawValue) banner; the table still records them.")
        }
        .opacity(model.isEnabled(module) ? 1 : 0.55)
    }

    /// The icon chosen for the module, or its own.
    @ViewBuilder private var moduleImage: some View {
        switch model.alerts.iconOverrides.override(for: IconOverrideStore.moduleIconEvent, in: module.category) {
        case .symbol(let name) where NSImage(systemSymbolName: name, accessibilityDescription: nil) != nil:
            Image(systemName: name).frame(width: 18)
        case .file(let path):
            if let image = NSImage(contentsOfFile: path) { Image(nsImage: image.resized(toFit: 18)) }
        default:
            Image(systemName: module.symbol).frame(width: 18)
        }
    }
}

private enum Pane {
    static let notifications = "Notifications"
    static let icons = "Icons"
    static let all = [notifications, icons]
}

/// Everything for one module: which notifications arrive, how much each says, and what
/// each one looks like.
private struct ModuleDetail: View {
    @Environment(AppModel.self) private var model
    let module: NoticeModule
    @Binding var pane: String
    @Binding var highlighted: String?
    var onShowPreview: () -> Void

    private var current: String { Pane.all.contains(pane) ? pane : Pane.notifications }

    var body: some View {
        Group {
            if current == Pane.icons { iconsPane } else { notificationsPane }
        }
        // An inset rather than a stacked control: from macOS 26 a scrolling form draws a
        // blurred edge across its top, and a stacked picker ends up underneath it.
        .safeAreaInset(edge: .top, spacing: 0) {
            Picker("", selection: Binding(get: { current }, set: { pane = $0 })) {
                ForEach(Pane.all, id: \.self) { Text($0).tag($0) }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .padding(.horizontal)
            .padding(.vertical, 8)
        }
        .navigationTitle(module.rawValue)
    }

    // MARK: Notifications

    private var notificationsPane: some View {
        @Bindable var model = model
        return Form {
            Section {
                Text(module.summary).font(.callout).foregroundStyle(.secondary)
            }

            Section("Notifications") {
                ForEach(module.events) { event in
                    Toggle(isOn: Binding(get: { model.isEnabled(event) }, set: { model.setEnabled(event, $0) })) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(event.title)
                            Text(event.summary).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    .toggleStyle(.checkbox)
                    .disabled(!model.isEnabled(module))
                }
            }

            Section {
                Picker("Notification", selection: $simulated) {
                    ForEach(module.events) { Text($0.title).tag($0) }
                }
                HStack {
                    Button("Simulate") { model.previewNotification(simulated.sample) }
                    Spacer()
                    Button("More in Preview", action: onShowPreview)
                }
            } header: {
                Text("Simulate a Notification")
            } footer: {
                Text("Shows a real banner for a made-up event. Nothing is recorded and the repeat and burst rules are ignored.")
                    .font(.caption).foregroundStyle(.secondary)
            }

            if module == .icmp { icmpTypesSection }

            Section("Notification fields (drag to reorder)") {
                ForEach(fieldsBinding) { $setting in
                    Toggle(setting.field.label, isOn: $setting.enabled).toggleStyle(.checkbox)
                }
                .onMove { indices, newOffset in
                    var list = model.fields(for: module)
                    list.move(fromOffsets: indices, toOffset: newOffset)
                    model.notificationFields[module.rawValue] = list
                }
            }
            .disabled(!model.isEnabled(module))

            Section {
                Button("Reset fields to defaults") { model.resetNotificationFields(for: module) }
                Text("These fields are for \(module.rawValue) banners only. The title always shows the protocol and service/port; the subtitle shows the source host or IP. Host is hidden when it equals the source IP, and empty fields are omitted.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
    }

    private var fieldsBinding: Binding<[NotificationFieldSetting]> {
        Binding(get: { model.fields(for: module) }, set: { model.notificationFields[module.rawValue] = $0 })
    }

    /// The same list as Settings ▸ Capture ▸ ICMP types to record: a type that is not
    /// recorded cannot raise a banner, so the two belong together.
    private var icmpTypesSection: some View {
        @Bindable var model = model
        return Section {
            ForEach(ICMPKind.allCases) { kind in
                Toggle(isOn: Binding(
                    get: { model.config.icmpKinds.contains(kind) },
                    set: { on in
                        if on { model.config.icmpKinds.insert(kind) } else { model.config.icmpKinds.remove(kind) }
                    })) {
                    VStack(alignment: .leading, spacing: 1) {
                        Text("\(kind.title)  ·  \(kind.typeNumbers)")
                        Text(kind.summary).font(.caption).foregroundStyle(.secondary)
                    }
                }
                .toggleStyle(.checkbox)
            }
            HStack {
                Button("Record all types") { model.config.icmpKinds = Set(ICMPKind.allCases) }
                Button("Defaults") { model.config.icmpKinds = ICMPKind.defaultEnabledSet }
            }
        } header: {
            Text("ICMP types that can notify")
        } footer: {
            Text("The same list as Settings ▸ Capture ▸ ICMP types to record. A type that is unchecked is neither recorded nor notified. Requests (ping, timestamp, information, address mask) become Ping Answered or Ping Unanswered; the other kinds become ICMP Message.")
                .font(.caption).foregroundStyle(.secondary)
        }
    }

    @State private var simulated: NoticeEvent = .tcpAccepted

    // MARK: Icons

    private var iconsPane: some View {
        ScrollViewReader { proxy in
            iconsForm
                .task(id: highlighted) {
                    guard let name = highlighted else { return }
                    // After the rows exist: the pane has only just been switched to.
                    try? await Task.sleep(nanoseconds: 350_000_000)
                    withAnimation { proxy.scrollTo(name, anchor: .center) }
                    try? await Task.sleep(nanoseconds: 2_200_000_000)
                    if highlighted == name { withAnimation { highlighted = nil } }
                }
        }
    }

    private var iconsForm: some View {
        let store = model.alerts.iconOverrides
        return Form {
            Section("Module icon") {
                HStack(spacing: 8) {
                    EventIconPicker(event: IconOverrideStore.moduleIconEvent, category: module.category,
                                    defaultImage: nil, defaultSymbol: module.symbol, store: store)
                    Text("Shown beside this module's name in the list").foregroundStyle(.secondary)
                    Spacer()
                    EventIconButtons(event: IconOverrideStore.moduleIconEvent, category: module.category, store: store)
                }
            }

            Section(module.rawValue) {
                ForEach(module.events) { event in
                    HStack(spacing: 8) {
                        // Leading: the icon is how someone recognises the row they came to change.
                        EventIconPicker(event: event.rawValue, category: module.category,
                                        defaultImage: event.artwork, defaultSymbol: event.defaultSymbol,
                                        store: store)
                        Text(event.title)
                        Spacer()
                        EventIconButtons(event: event.rawValue, category: module.category, store: store)
                        Toggle("", isOn: Binding(get: { model.isEnabled(event) }, set: { model.setEnabled(event, $0) }))
                            .labelsHidden()
                            .toggleStyle(.checkbox)
                            .disabled(!model.isEnabled(module))
                    }
                    .id(event.rawValue)
                    .padding(.vertical, 2)
                    .background(RoundedRectangle(cornerRadius: 8)
                        .fill(Color.accentColor.opacity(highlighted == event.rawValue ? 0.25 : 0)))
                }
            }

            Section {
                HStack {
                    Spacer()
                    Button("Restore Default Icons") { store.resetAll() }
                        .disabled(store.overrides.isEmpty)
                }
            }
        }
        .formStyle(.grouped)
    }
}
