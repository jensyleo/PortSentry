import Testing
import Foundation
@testable import PortSentryCore

@Suite("Capture interfaces")
struct CaptureInterfacesTests {

    @Test func candidatesNeedARoutableAddress() {
        #expect(CaptureInterface.isCandidate(name: "en0", addresses: ["10.0.0.5", "fe80::1"]))
        #expect(CaptureInterface.isCandidate(name: "utun3", addresses: ["10.8.0.2"]))
        #expect(CaptureInterface.isCandidate(name: "en5", addresses: ["2001:db8::5"]))
        #expect(!CaptureInterface.isCandidate(name: "en3", addresses: []))                  // bridge member / unplugged
        #expect(!CaptureInterface.isCandidate(name: "utun0", addresses: ["fe80::abcd"]))    // the system's own tunnel
        #expect(!CaptureInterface.isCandidate(name: "en0", addresses: ["169.254.3.4"]))     // no DHCP answer
    }

    @Test func systemFamiliesAreNeverCaptured() {
        for name in ["lo0", "awdl0", "llw0", "pktap0", "anpi0", "gif0", "stf0", "ap1", "nan0"] {
            #expect(!CaptureInterface.isCandidate(name: name, addresses: ["10.0.0.1"]))
        }
    }

    @Test func automaticSelectionTakesEveryCandidate() {
        let all = [CaptureInterface(name: "en0", addresses: ["10.0.0.5"]),
                   CaptureInterface(name: "en4", addresses: ["192.168.9.2"]),
                   CaptureInterface(name: "utun1", addresses: ["fe80::1"])]
        #expect(CaptureSelection.automatic.resolve(available: all) == ["en0", "en4"])
    }

    @Test func chosenSelectionKeepsOnlyWhatExists() {
        let all = [CaptureInterface(name: "en0", addresses: ["10.0.0.5"])]
        let choice = CaptureSelection(mode: .selected, names: ["en0", "en7", "../etc"])
        #expect(choice.resolve(available: all) == ["en0"])
    }

    @Test func namesAreValidated() {
        #expect(CaptureInterface.isValidName("en0"))
        #expect(CaptureInterface.isValidName("utun12"))
        #expect(!CaptureInterface.isValidName(""))
        #expect(!CaptureInterface.isValidName("en0; rm"))
        #expect(!CaptureInterface.isValidName("0en"))
    }

    @Test func controlMessagesRoundTripAndEventsAreNotControl() throws {
        let enc = HelperProtocol.encoder(), dec = HelperProtocol.decoder()
        let sel = ControlMessage.selection(CaptureSelection(mode: .selected, names: ["en0"]))
        let data = try enc.encode(sel)
        #expect(ControlMessage.looksLikeControl(data))
        #expect(try dec.decode(ControlMessage.self, from: data) == sel)
        let st = ControlMessage.status(CaptureStatus(capturing: ["en0"], failed: ["en3": "x"]))
        #expect(try dec.decode(ControlMessage.self, from: try enc.encode(st)) == st)
        let event = IncomingEvent(srcIP: "1.2.3.4", srcPort: 1, dstIP: "5.6.7.8", dstPort: 22, proto: .tcp, action: .attempt, severity: .info, source: .packetCapture)
        #expect(!ControlMessage.looksLikeControl(try enc.encode(event)))
    }
}

@Suite("Capture selection: default route")
struct DefaultRouteSelectionTests {
    @Test func defaultRouteCapturesOnlyThePrimaryInterface() {
        let all = [CaptureInterface(name: "en0", addresses: ["10.0.0.5"]),
                   CaptureInterface(name: "en4", addresses: ["192.168.9.2"])]
        let sel = CaptureSelection(mode: .defaultRoute)
        #expect(sel.resolve(available: all, primary: "en4") == ["en4"])
        #expect(sel.resolve(available: all, primary: nil).isEmpty)
        #expect(sel.resolve(available: all, primary: "en9").isEmpty)
    }
}
