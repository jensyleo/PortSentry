import SwiftUI
import PortSentryCore

struct ContentView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openWindow) private var openWindow
    @Environment(\.openSettings) private var openSettings
    @State private var selection: Set<IncomingEvent.ID> = []
    @AppStorage("showInspector") private var showInspector = false

    var body: some View {
        @Bindable var model = model
        VStack(spacing: 0) {
            StatusBar()
            Divider()
            EventTable(selection: $selection)
        }
        .inspector(isPresented: $showInspector) {
            EventInspector(event: selection.count == 1 ? model.filteredEvents.first { selection.contains($0.id) } : nil)
                .inspectorColumnWidth(min: 280, ideal: 320, max: 480)
        }
        .onChange(of: model.focusedEventID) { _, id in
            if let id { selection = [id]; showInspector = true }
        }
        .onAppear {
            model.openMainWindow = { openWindow(id: "main") }
            model.openSettingsWindow = { openSettings() }
            model.openAuxiliaryWindow = { openWindow(id: $0) }
            model.refreshHelperInstalled()
        }
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button {
                    model.toggle()
                } label: {
                    Label(model.isRunning ? "Stop" : "Start",
                          systemImage: model.isRunning ? "stop.fill" : "play.fill")
                }
            }
            ToolbarItem {
                TextField("Filter IP / port / event", text: $model.searchText)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 220)
            }
            ToolbarItem {
                Picker("Severity", selection: $model.minimumSeverity) {
                    Text("All").tag(Severity.info)
                    Text("Warning+").tag(Severity.warning)
                    Text("Critical").tag(Severity.critical)
                }
            }
            ToolbarItem {
                Button { showInspector.toggle() } label: { Label("Inspector", systemImage: "sidebar.right") }
                    .help("Show or hide the details sidebar")
            }
            ToolbarItem {
                Menu {
                    Button("Export CSV…") { export(.csv) }
                    Button("Export JSON…") { export(.json) }
                    Divider()
                    Button("Clear history", role: .destructive) { model.clearHistory() }
                } label: {
                    Label("More", systemImage: "ellipsis.circle")
                }
            }
        }
        .navigationTitle("Port Sentry")
    }

    private enum ExportFormat { case csv, json }

    private func export(_ format: ExportFormat) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = format == .csv ? "port-sentry-events.csv" : "port-sentry-events.json"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            switch format {
            case .csv:
                try model.exportCSV().write(to: url, atomically: true, encoding: .utf8)
            case .json:
                try model.exportJSON()?.write(to: url)
            }
        } catch {
            NSSound.beep()
        }
    }
}
