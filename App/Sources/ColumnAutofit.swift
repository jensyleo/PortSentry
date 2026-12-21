import SwiftUI
import AppKit

/// Double-clicking the divider at the right edge of a column header sizes that column to
/// its widest content, like a native table. SwiftUI's `Table` has no such feature, but it is
/// an `NSTableView`, so this finds it and sets the column width directly.
struct ColumnAutofit: NSViewRepresentable {
    /// Every cell's text for the column with this header title (header text is added here).
    let cellTexts: (_ columnTitle: String) -> [String]
    /// Header titles whose cells use a monospaced / bold font, to measure them correctly.
    var monospaced: Set<String> = []
    var bold: Set<String> = []

    func makeNSView(context: Context) -> NSView {
        let view = NSView()
        context.coordinator.install(for: view)
        return view
    }

    func updateNSView(_ nsView: NSView, context: Context) {
        context.coordinator.parent = self
    }

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    @MainActor
    final class Coordinator {
        var parent: ColumnAutofit
        nonisolated(unsafe) private var monitor: Any?
        private weak var anchor: NSView?

        init(_ parent: ColumnAutofit) { self.parent = parent }

        deinit { if let monitor { NSEvent.removeMonitor(monitor) } }

        func install(for view: NSView) {
            anchor = view
            monitor = NSEvent.addLocalMonitorForEvents(matching: .leftMouseDown) { [weak self] event in
                guard let self, event.clickCount == 2, self.handle(event) else { return event }
                return nil   // consumed: do not also sort by the column
            }
        }

        private func handle(_ event: NSEvent) -> Bool {
            guard let window = anchor?.window, event.window === window,
                  let table = Self.findTable(in: window.contentView),
                  let header = table.headerView else { return false }
            let point = header.convert(event.locationInWindow, from: nil)
            guard header.bounds.contains(point) else { return false }
            // The divider is the column's right edge, give or take a few points.
            for index in 0..<table.numberOfColumns {
                let rect = header.headerRect(ofColumn: index)
                if abs(point.x - rect.maxX) <= 4 {
                    fit(table.tableColumns[index])
                    return true
                }
            }
            return false
        }

        private func fit(_ column: NSTableColumn) {
            let title = column.headerCell.stringValue
            let base = NSFont.systemFontSize
            let font: NSFont = parent.monospaced.contains(title)
                ? .monospacedSystemFont(ofSize: base, weight: .regular)
                : parent.bold.contains(title) ? .boldSystemFont(ofSize: base) : .systemFont(ofSize: base)
            func width(_ text: String, _ font: NSFont) -> CGFloat {
                (text as NSString).size(withAttributes: [.font: font]).width
            }
            // Header: title plus room for the sort arrow.
            var widest = width(title, .systemFont(ofSize: base, weight: .semibold)) + 24
            for text in parent.cellTexts(title) { widest = max(widest, width(text, font) + 20) }
            column.width = min(max(widest.rounded(.up), column.minWidth), column.maxWidth)
        }

        private static func findTable(in view: NSView?) -> NSTableView? {
            guard let view else { return nil }
            if let table = view as? NSTableView { return table }
            for sub in view.subviews { if let found = findTable(in: sub) { return found } }
            return nil
        }
    }
}
