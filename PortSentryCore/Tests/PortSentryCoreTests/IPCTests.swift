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

    @Test("When the helper goes away, the service's stream ends so the app can reconnect")
    func streamEndsWhenHelperDies() async throws {
        let path = NSTemporaryDirectory() + "pstest-end-\(getpid()).sock"
        defer { unlink(path) }
        let server = LocalSocketServer(path: path, verifyPeer: nil)
        try server.start(ownerUID: nil)

        let dbURL = URL(fileURLWithPath: NSTemporaryDirectory() + "pstest-end-\(getpid()).sqlite")
        defer { try? FileManager.default.removeItem(at: dbURL) }
        let service = MonitorService(config: MonitorConfiguration(), store: try EventStore(url: dbURL),
                                     client: HelperClient(path: path))
        let stream = await service.start()
        try await Task.sleep(for: .milliseconds(400))   // connected

        server.stop()                                    // the helper dies

        let ended = await withTaskGroup(of: Bool.self) { group in
            group.addTask { for await _ in stream {}; return true }
            group.addTask { try? await Task.sleep(for: .seconds(5)); return false }
            let r = await group.next() ?? false
            group.cancelAll()
            return r
        }
        #expect(ended)
        #expect(await service.isRunning == false)
    }

    @Test("Writing to a client that has already gone must not kill the process (SIGPIPE)")
    func broadcastToClosedClientSurvives() async throws {
        let path = NSTemporaryDirectory() + "pstest-pipe-\(getpid()).sock"
        defer { unlink(path) }
        let server = LocalSocketServer(path: path, verifyPeer: nil)
        try server.start(ownerUID: nil)
        defer { server.stop() }

        // A raw client that connects and immediately disappears.
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        var addr = sockaddr_un(); addr.sun_family = sa_family_t(AF_UNIX)
        _ = withUnsafeMutableBytes(of: &addr.sun_path) { raw in path.withCString { strncpy(raw.baseAddress!.assumingMemoryBound(to: CChar.self), $0, raw.count - 1) } }
        let connected = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        #expect(connected == 0)
        try await Task.sleep(for: .milliseconds(200))
        close(fd)
        try await Task.sleep(for: .milliseconds(100))

        // Several writes: the first may succeed, a later one hits the closed peer.
        for _ in 0..<5 { server.broadcast(Data("{}\n".utf8)); try await Task.sleep(for: .milliseconds(30)) }
        #expect(Bool(true))   // reaching here means the process was not terminated
    }
}
