import Testing
import Foundation
@testable import PortSentryCore

@Suite("IPC helper ↔ app")
struct IPCTests {

    @Test("An event broadcast by the server arrives decoded at the client")
    func roundTrip() async throws {
        let path = NSTemporaryDirectory() + "pstest-\(getpid()).sock"
        defer { unlink(path) }

        // Server without peer verification (the test process is not the app).
        let server = LocalSocketServer(path: path, verifyPeer: nil)
        try server.start(ownerUID: nil)
        defer { server.stop() }

        let client = HelperClient(path: path)
        let stream = client.start()
        defer { client.stop() }

        // Wait for the client to connect and the server to accept it.
        try await Task.sleep(for: .milliseconds(300))
        #expect(client.connectionError == nil)

        let original = IncomingEvent(
            srcIP: "198.51.100.9", srcPort: 44321,
            dstIP: "192.168.1.20", dstPort: 22,
            proto: .tcp, action: .attempt, severity: .info, source: .packetCapture
        )
        var line = try HelperProtocol.encoder().encode(original)
        line.append(0x0A)
        server.broadcast(line)

        let received = try await withThrowingTaskGroup(of: IncomingEvent?.self) { group in
            group.addTask {
                for await e in stream { return e }
                return nil
            }
            group.addTask {
                try await Task.sleep(for: .seconds(2))
                return nil
            }
            let r = try await group.next() ?? nil
            group.cancelAll()
            return r
        }

        let e = try #require(received)
        #expect(e.srcIP == original.srcIP)
        #expect(e.srcPort == original.srcPort)
        #expect(e.dstPort == 22)
        #expect(e.proto == .tcp)
    }
}
