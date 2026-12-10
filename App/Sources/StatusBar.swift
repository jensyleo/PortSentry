import SwiftUI
import PortSentryCore

/// Top bar with the monitor status and warnings.
struct StatusBar: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        HStack(spacing: 12) {
            let active = model.isRunning && model.helperInstalled
            Circle()
                .fill(active ? Color.green : Color.secondary)
                .frame(width: 10, height: 10)
            Text(active ? "Monitor active" : "Monitor stopped")
                .font(.headline)

            if !model.helperInstalled {
                // Helper missing (not installed or just uninstalled) → prompt + install.
                Label("Capture helper not installed", systemImage: "shield.slash")
                    .foregroundStyle(.secondary)
                Button {
                    model.installHelper()
                } label: {
                    if model.helperBusy {
                        ProgressView().controlSize(.small)
                    } else {
                        Text("Install helper…")
                    }
                }
                .disabled(model.helperBusy)
            } else if model.helperOutdated {
                // Installed daemon is older than this app build → offer update.
                Label("Capture helper needs updating", systemImage: "arrow.triangle.2.circlepath")
                    .foregroundStyle(.orange)
                Button {
                    model.installHelper()
                } label: {
                    if model.helperBusy {
                        ProgressView().controlSize(.small)
                    } else {
                        Text("Update helper…")
                    }
                }
                .disabled(model.helperBusy)
            } else if let error = model.captureError {
                // Helper installed but unreachable — a real issue.
                Label(error, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.red)
                    .lineLimit(2)
                    .help(error)
            }

            Spacer()

            Text("\(model.events.count) events")
                .foregroundStyle(.secondary)
                .monospacedDigit()
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
    }
}
