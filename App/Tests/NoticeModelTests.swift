import Testing
import AppKit
import PortSentryCore
@testable import PortSentry

@Suite("Notification model")
@MainActor
struct NoticeModelTests {

    @Test func everySampleMapsBackToItsOwnNotification() {
        for event in NoticeEvent.allCases {
            #expect(NoticeEvent.of(event.sample) == event, "\(event.rawValue)")
        }
    }

    @Test func everyNotificationBelongsToOneModuleAndHasText() {
        for event in NoticeEvent.allCases {
            #expect(NoticeModule.allCases.contains(event.module))
            #expect(!event.title.isEmpty && !event.summary.isEmpty)
        }
        for module in NoticeModule.allCases {   // TCP and UDP may share a title; inside a module they must not
            #expect(Set(module.events.map(\.title)).count == module.events.count, "\(module.rawValue)")
        }
        #expect(NoticeModule.allCases.flatMap(\.events).count == NoticeEvent.allCases.count)
    }

    @Test func everyNotificationHasItsOwnIcon() {
        for event in NoticeEvent.allCases {
            #expect(event.artwork != nil, "missing asset Notice\(event.rawValue)")
            #expect(event.artworkData != nil)
        }
    }

    @Test func outlineColourFollowsTheState() {
        #expect(NoticeEvent.tcpAccepted.emphasis == .positive)
        #expect(NoticeEvent.udpRejected.emphasis == .negative)
        #expect(NoticeEvent.tcpNoResponse.emphasis == nil)
        #expect(NoticeEvent.tcpScanProbe.emphasis == .warning)
        #expect(NoticeEvent.detectionPortScan.emphasis == .warning)
    }

    @Test func profilesSelectTheDocumentedSets() {
        let minimal = NoticeProfile.minimal.events ?? []
        let recommended = NoticeProfile.recommended.events ?? []
        let all = NoticeProfile.all.events ?? []
        #expect(NoticeProfile.custom.events == nil)
        #expect(all == Set(NoticeEvent.allCases))
        #expect(minimal.isSubset(of: recommended) && recommended.isSubset(of: all))
        #expect(minimal.contains(.tcpScanProbe) && minimal.contains(.detectionFlood))
        #expect(!recommended.contains(.udpNoResponse) && !recommended.contains(.icmpInformational))
    }

    @Test func liveEventsAreClassified() {
        func ev(_ proto: NetworkProtocol, _ action: EventAction, detail: String? = nil) -> IncomingEvent {
            IncomingEvent(srcIP: "203.0.113.9", srcPort: 5000, dstIP: "10.0.0.5", dstPort: proto == .icmp ? 0 : 22,
                          proto: proto, action: action, severity: .info, source: .packetCapture, detail: detail)
        }
        #expect(NoticeEvent.of(ev(.tcp, .accepted)) == .tcpAccepted)
        #expect(NoticeEvent.of(ev(.tcp, .rejected)) == .tcpRejected)
        #expect(NoticeEvent.of(ev(.tcp, .unanswered)) == .tcpNoResponse)
        #expect(NoticeEvent.of(ev(.udp, .rejected)) == .udpRejected)
        #expect(NoticeEvent.of(ev(.tcp, .attempt, detail: "Scan probe: NULL scan (no flags)")) == .tcpScanProbe)
        #expect(NoticeEvent.of(ev(.icmp, .accepted, detail: ICMPKind.detail(type: 8, v6: false))) == .icmpAccepted)
        #expect(NoticeEvent.of(ev(.icmp, .attempt, detail: ICMPKind.detail(type: 3, v6: false))) == .icmpInformational)
        #expect(NoticeEvent.of(ev(.tcp, .portScan)) == .detectionPortScan)
        #expect(NoticeEvent.of(ev(.tcp, .flood)) == .detectionFlood)
        #expect(NoticeEvent.of(ev(.tcp, .blocked)) == .detectionBlocked)
    }
}

@Suite("Notification fields")
struct NotificationFieldTests {

    @Test func fieldsThatCannotExistAreNotOffered() {
        let icmp = NotificationSettings.defaultFields(for: .icmp).map(\.field)
        #expect(!icmp.contains(.destinationPort) && !icmp.contains(.process) && !icmp.contains(.flags))
        let tcp = NotificationSettings.defaultFields(for: .tcp).map(\.field)
        #expect(tcp.contains(.flags) && tcp.contains(.interface))
    }

    @Test func savedListsGainNewFieldsAndLoseInapplicableOnes() {
        let saved = [NotificationFieldSetting(field: .sourceIP, enabled: true),
                     NotificationFieldSetting(field: .flags, enabled: true)]
        let result = NotificationSettings.normalized(saved, for: .icmp)
        #expect(!result.contains { $0.field == .flags })
        #expect(result.first { $0.field == .interface }?.enabled == true)
        #expect(Set(result.map(\.field)) == Set(NotificationField.allCases.filter { $0.applies(to: .icmp) }))
    }
}
