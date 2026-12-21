import SwiftUI

/// Settings ▸ History: the banners that were shown, newest first.
struct HistoryView: View {
    @Bindable var store: NotificationHistoryStore
    @State private var isConfirmingClear = false

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Toggle("Keep a history of notifications", isOn: Binding(
                get: { store.isEnabled }, set: { store.isEnabled = $0 }))
                .toggleStyle(.checkbox)

            HStack {
                Text("Keep for:")
                Slider(value: Binding(get: { store.retentionDays }, set: { store.retentionDays = $0 }),
                       in: 1...90, step: 1)
                    .frame(width: 220)
                Text("^[\(Int(store.retentionDays)) day](inflect: true)")
                    .monospacedDigit().frame(width: 60, alignment: .leading)
            }
            .disabled(!store.isEnabled)

            HStack {
                Text("Recent notifications:")
                Spacer()
                Button("Clear History…") { isConfirmingClear = true }.disabled(store.entries.isEmpty)
            }

            if store.entries.isEmpty {
                ContentUnavailableView(
                    "Nothing Yet", systemImage: "clock",
                    description: Text(store.isEnabled ? "Notifications appear here once something happens."
                                                      : "History is switched off, so nothing is being written down."))
            } else {
                Table(store.entries) {
                    TableColumn("Date") { (entry: HistoryEntry) in
                        Text(entry.at, format: .dateTime.day().month().year().hour().minute().second())
                            .monospacedDigit()
                    }
                    .width(min: 150, ideal: 170)
                    TableColumn("Notification") { (entry: HistoryEntry) in Text(entry.oneLine).textSelection(.enabled) }
                }
            }
        }
        .padding(12)
        .confirmationDialog("Clear the whole history?", isPresented: $isConfirmingClear, titleVisibility: .visible) {
            Button("Clear History", role: .destructive) { store.clear() }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("^[\(store.entries.count) notification](inflect: true) will be forgotten. This cannot be undone.")
        }
    }
}
