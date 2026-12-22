import SwiftUI
import AppKit
import SignalCore
import PortSentryCore

struct SettingsView: View {
    @Environment(AppModel.self) private var model
    @State private var tab = "general"
    @State private var noticeModule: String?
    @State private var noticePane = "Notifications"
    @State private var noticeHighlight: String?

    var body: some View {
        @Bindable var model = model
        VStack(spacing: 0) {
        TabView(selection: $tab) {
            // MARK: General
            Form {
                Section("Icon") {
                    Picker("Show icon in", selection: Binding(
                        get: { model.iconMode },
                        set: { newValue in
                            model.iconMode = newValue
                            if newValue == .noIcon { warnNoIcon() }
                        }
                    )) {
                        Text("Dock only").tag(IconMode.dock)
                        Text("Menu bar only").tag(IconMode.menuBar)
                        Text("Dock and menu bar").tag(IconMode.both)
                        Text("No icon").tag(IconMode.noIcon)
                    }
                    Text("In menu-bar or no-icon mode, closing the window keeps Port Sentry running in the background; reopen it from the menu-bar item (if any) or by launching the app again. With No icon there is neither a Dock icon nor a menu-bar item.")
                        .font(.caption).foregroundStyle(.secondary)
                }
                Section("Network interfaces") {
                    Picker("Capture on", selection: $model.config.captureSelection.mode) {
                        Text("The default route (the one used for the Internet)").tag(CaptureSelection.Mode.defaultRoute)
                        Text("Every interface Port Sentry detects (recommended)").tag(CaptureSelection.Mode.automatic)
                        Text("Only the ones I choose").tag(CaptureSelection.Mode.selected)
                    }
                    ForEach(model.captureInterfaceRows) { row in
                        HStack {
                            if model.config.captureSelection.mode == .selected {
                                Toggle("", isOn: model.interfaceBinding(row.name)).labelsHidden()
                            }
                            VStack(alignment: .leading, spacing: 1) {
                                HStack(spacing: 6) {
                                    Text(InterfaceNames.label(for: row.name))
                                    if row.name == model.primaryInterface {
                                        Text("Default route").font(.caption2).padding(.horizontal, 5).padding(.vertical, 1)
                                            .background(.blue.opacity(0.2), in: Capsule())
                                    }
                                }
                                Text(row.addresses.isEmpty ? "Not connected" : row.addresses.prefix(2).joined(separator: " · "))
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                            Spacer()
                            Text(model.captureState(of: row.name)).font(.caption).foregroundStyle(model.captureStateColor(of: row.name))
                        }
                    }
                    Text("Port Sentry lists the interfaces that have an address — Wi-Fi, Ethernet, USB or Thunderbolt adapters, VPN tunnels — and follows them as they come and go. Interfaces with no address, or only a link-local one, carry nothing aimed at this Mac and are left out. Needs the helper updated.")
                        .font(.caption).foregroundStyle(.secondary)
                }
                Section("Uninstall") {
                    HStack {
                        Button("Uninstall App and Helper…", role: .destructive) {
                            Uninstaller.confirmAndUninstall(scope: .both, model: model)
                        }
                        Button("App Only…", role: .destructive) {
                            Uninstaller.confirmAndUninstall(scope: .app, model: model)
                        }
                        Button("Helper Only…", role: .destructive) {
                            Uninstaller.confirmAndUninstall(scope: .helper, model: model)
                        }
                        .disabled(!model.helperInstalled)
                    }
                    Text("App and Helper removes everything (app, capture helper, local history, preferences). App Only leaves the capture helper installed; Helper Only removes just the daemon.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            .formStyle(.grouped)
            .onAppear { model.refreshCaptureInterfaces() }
            .tabItem { Label("General", systemImage: "gearshape") }
            .tag("general")

            // MARK: Appearance (SignalCore banners)
            BannerAppearanceView(
                store: model.alerts.appearance,
                themes: model.alerts.themes,
                moduleNames: NoticeModule.allCases.map(\.rawValue),
                samples: AlertCenter.appearanceSamples,
                showTest: { model.sendTestNotification() }
            )
            .tabItem { Label("Appearance", systemImage: "paintbrush") }
            .tag("appearance")

            // MARK: Capture
            Form {
                Section("Capture helper") {
                    HStack {
                        Image(systemName: helperIcon)
                            .foregroundStyle(helperIconColor)
                        Text(helperStatusText)
                        Spacer()
                        if model.helperBusy {
                            ProgressView().controlSize(.small)
                        } else if !model.helperInstalled {
                            Button("Install…") { model.installHelper() }
                        } else {
                            if model.helperOutdated {
                                Button("Update…") { model.installHelper() }
                            }
                            Button("Uninstall…", role: .destructive) { model.uninstallHelper() }
                        }
                    }
                    if let message = model.helperMessage {
                        Text(message).font(.caption).foregroundStyle(.secondary)
                    }
                    Text("Capture is performed by a privileged daemon (portsentryd) so that only PortSentry sees the traffic. Installing asks once for your administrator password; afterwards the app connects automatically, even after a reboot.")
                        .font(.caption).foregroundStyle(.secondary)
                }
                Section {
                    discoveryRow("TCP", broadcast: $model.config.discoveryFilter.tcpBroadcast,
                                 multicast: $model.config.discoveryFilter.tcpMulticast)
                    discoveryRow("UDP", broadcast: $model.config.discoveryFilter.udpBroadcast,
                                 multicast: $model.config.discoveryFilter.udpMulticast)
                    discoveryRow("ICMP", broadcast: $model.config.discoveryFilter.icmpBroadcast,
                                 multicast: $model.config.discoveryFilter.icmpMulticast)
                } header: {
                    Text("Ignore broadcast and multicast traffic")
                } footer: {
                    Text("Checked = not recorded. Broadcast is traffic to 255.255.255.255 or your network's broadcast address (e.g. 192.168.1.255); multicast is traffic to a group address (224.0.0.0/4, ff00::/8). Both are device-discovery chatter — mDNS, SSDP, NetBIOS, media servers announcing themselves — not connections aimed at this Mac. Uncheck to record it. Rows already saved stay.")
                        .font(.caption).foregroundStyle(.secondary)
                }
                Section {
                    ForEach(ICMPKind.allCases) { kind in
                        Toggle(isOn: icmpBinding(kind)) {
                            VStack(alignment: .leading, spacing: 1) {
                                Text("\(kind.title)  ·  \(kind.typeNumbers)")
                                Text(kind.summary).font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    }
                    HStack {
                        Button("Record all types") { model.config.icmpKinds = Set(ICMPKind.allCases) }
                        Button("Defaults") { model.config.icmpKinds = ICMPKind.defaultEnabledSet }
                    }
                } header: {
                    Text("ICMP types to record")
                } footer: {
                    Text("Checked = recorded. Requests aimed at this Mac (ping, timestamp, information, address mask) are on by default and get a state: Accepted if this Mac answers, No response if not. The other kinds are informational — replies, errors, redirects, router and neighbor discovery — and are recorded as they arrive.")
                        .font(.caption).foregroundStyle(.secondary)
                }
                Section {
                    TextField(
                        "Ignored IPs",
                        text: Binding(
                            get: { model.config.ignoredIPs.sorted().joined(separator: ", ") },
                            set: { model.config.ignoredIPs = parseIPs($0) }
                        ),
                        prompt: Text("e.g. 45.33.15.10, 192.168.1.*, 10.0.0.1-10.0.0.50")
                    )
                    .labelsHidden()
                    .textFieldStyle(.roundedBorder)
                } header: {
                    Text("Ignored IPs")
                } footer: {
                    Text("Inbound traffic from these IPs is not recorded. Supports exact IPs, wildcards (192.168.1.*), and ranges (192.168.1.10-192.168.1.50 or 192.168.1.10-50). Comma-separated.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            .formStyle(.grouped)
            .tabItem { Label("Capture", systemImage: "dot.radiowaves.left.and.right") }
            .tag("capture")

            // MARK: Alerts
            List {
                Section("Notifications") {
                    Toggle("Enable notifications", isOn: $model.config.notificationsEnabled)
                    Picker("Style", selection: $model.alertStyle) {
                        ForEach(AlertStyle.allCases, id: \.self) { Text($0.label).tag($0) }
                    }
                    HStack {
                        Text(model.alertStyle == .banner
                             ? "Banners are drawn by Port Sentry; set their look in the Appearance tab."
                             : "Delivered through macOS Notification Center.")
                            .font(.caption).foregroundStyle(.secondary)
                        Spacer()
                        Button("Send a Test Notification") { model.sendTestNotification() }
                    }
                }
                Section {
                    Picker("Same connection repeated within", selection: $model.config.notificationRules.cooldownSeconds) {
                        Text("Notify every connection").tag(0)
                        Text("1 second").tag(1)
                        Text("3 seconds (recommended)").tag(3)
                        Text("10 seconds").tag(10)
                        Text("30 seconds").tag(30)
                        Text("1 minute").tag(60)
                        Text("5 minutes").tag(300)
                    }
                    Picker("Maximum notifications in a burst", selection: $model.config.notificationRules.burstLimit) {
                        Text("Unlimited").tag(0)
                        Text("3 per 10 seconds").tag(3)
                        Text("5 per 10 seconds (recommended)").tag(5)
                        Text("10 per 10 seconds").tag(10)
                        Text("20 per 10 seconds").tag(20)
                    }
                    Picker("Notify for", selection: $model.config.notificationRules.sources) {
                        ForEach(NotificationRules.Sources.allCases, id: \.self) { Text($0.label).tag($0) }
                    }
                    TextField("Only these ports", text: portsBinding(\.onlyPorts),
                              prompt: Text("empty = all ports, e.g. 22, 3389"))
                    TextField("Never these ports", text: portsBinding(\.mutedPorts),
                              prompt: Text("e.g. 5353, 137"))
                } header: {
                    Text("Rules")
                } footer: {
                    Text("A connection repeated inside the interval, and anything over the burst limit (e.g. a port scan), is recorded in the table but not notified; the next notification says how many were held back.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            .tabItem { Label("Alerts", systemImage: "bell") }
            .tag("alerts")

            NotificationsSettingsView(selection: $noticeModule, pane: $noticePane, highlighted: $noticeHighlight, onShowPreview: { tab = "preview" })
                .tabItem { Label("Notifications", systemImage: "bell.badge") }
                .tag("notifications")

            NotificationPreviewView(editIcons: { module, event in
                noticeModule = module.id; noticePane = "Icons"; noticeHighlight = event?.rawValue; tab = "notifications"
            })
                .tabItem { Label("Preview", systemImage: "eye") }
                .tag("preview")

            HistoryView(store: model.alerts.history)
                .tabItem { Label("History", systemImage: "clock.arrow.circlepath") }
                .tag("history")
        }
        DoneFooter()
        }
        .frame(minWidth: 680, idealWidth: 680, minHeight: 520, idealHeight: 740)
    }

    private var helperStatusText: String {
        guard model.helperInstalled else { return "Not installed" }
        return model.helperOutdated ? "Installed (update available)" : "Installed"
    }
    private var helperIcon: String {
        guard model.helperInstalled else { return "xmark.seal" }
        return model.helperOutdated ? "exclamationmark.triangle.fill" : "checkmark.seal.fill"
    }
    private var helperIconColor: Color {
        guard model.helperInstalled else { return .secondary }
        return model.helperOutdated ? .orange : .green
    }

    /// Text binding for a port-set rule (comma/space separated).
    private func portsBinding(_ keyPath: WritableKeyPath<NotificationRules, Set<Int>>) -> Binding<String> {
        Binding(
            get: { model.config.notificationRules[keyPath: keyPath].sorted().map(String.init).joined(separator: ", ") },
            set: { model.config.notificationRules[keyPath: keyPath] = NotificationRules.parsePorts($0) }
        )
    }

    private func parseIPs(_ text: String) -> Set<String> {
        Set(text.split(whereSeparator: { ",; ".contains($0) }).map(String.init))
    }

    private func warnNoIcon() {
        let alert = NSAlert()
        alert.messageText = "No icon selected"
        alert.informativeText = """
        Port Sentry will run with no Dock icon and no menu-bar item. It keeps \
        monitoring in the background. To open its window again, launch Port Sentry \
        from Launchpad, Spotlight or Finder.
        """
        alert.addButton(withTitle: "OK")
        alert.runModal()
    }

    /// One protocol's pair of switches: ignore its broadcast and/or multicast traffic.
    private func discoveryRow(_ title: String, broadcast: Binding<Bool>, multicast: Binding<Bool>) -> some View {
        LabeledContent(title) {
            HStack(spacing: 18) {
                Toggle("Broadcast", isOn: broadcast)
                Toggle("Multicast", isOn: multicast)
            }
            .toggleStyle(.checkbox)
        }
    }

    private func icmpBinding(_ kind: ICMPKind) -> Binding<Bool> {
        Binding(
            get: { model.config.icmpKinds.contains(kind) },
            set: { on in
                if on { model.config.icmpKinds.insert(kind) } else { model.config.icmpKinds.remove(kind) }
            }
        )
    }
}
