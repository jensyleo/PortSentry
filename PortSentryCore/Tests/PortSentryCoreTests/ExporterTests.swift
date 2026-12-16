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

    @Test("CSV and JSON carry the TCP flags")
    func exportsFlags() throws {
        let e = IncomingEvent(srcIP: "10.0.0.2", srcPort: 40000, dstIP: "10.0.0.1", dstPort: 22,
                              proto: .tcp, action: .attempt, severity: .warning, source: .packetCapture,
                              detail: "Scan probe: XMAS scan (FIN+PSH+URG)", tcpFlags: "FIN+PSH+URG")
        let lines = EventExporter.csv([e]).split(separator: "\n")
        #expect(lines[0].contains(",tcp_flags,"))
        #expect(lines[1].contains(",FIN+PSH+URG,"))
        let json = String(decoding: try EventExporter.json([e]), as: UTF8.self)
        #expect(json.contains("FIN+PSH+URG"))
    }
}
