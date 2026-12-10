import Testing
@testable import PortSentryCore

@Suite("Exporter")
struct ExporterTests {
    @Test("Formula-like values are neutralized in CSV")
    func formulaInjection() {
        #expect(EventExporter.escapeCSV("=HYPERLINK(\"x\")") == "\"'=HYPERLINK(\"\"x\"\")\"")
        #expect(EventExporter.escapeCSV("+1") == "'+1")
        #expect(EventExporter.escapeCSV("@cmd") == "'@cmd")
        #expect(EventExporter.escapeCSV("-2") == "'-2")
    }

    @Test("Ordinary values are untouched; commas still quote")
    func ordinary() {
        #expect(EventExporter.escapeCSV("sshd") == "sshd")
        #expect(EventExporter.escapeCSV("a,b") == "\"a,b\"")
        #expect(EventExporter.escapeCSV("") == "")
    }
}
