import Testing
import Foundation
import Darwin
@testable import PortSentryCore

@Suite("HoneypotMonitor")
struct HoneypotMonitorTests {

    /// Opens a TCP honeypot and checks that a real inbound connection produces
    /// an `.attempt` event with the correct source IP.
    @Test("An inbound connection to the honeypot emits an event")
    func honeypotEmitsEventOnConnect() async throws {
        let monitor = HoneypotMonitor()
        var config = MonitorConfiguration.default
        let port = 53987
        config.honeypotTCPPorts = [port]
        config.honeypotUDPPorts = []

        let stream = monitor.start(config: config)
        defer { monitor.stop() }

        // Give the listener time to bind the port.
        try await Task.sleep(for: .milliseconds(400))

        // Connect a real TCP socket to 127.0.0.1:port.
        try connectTCP(host: "127.0.0.1", port: port)

        // Wait for the first event with a timeout.
        let event = try await withThrowingTaskGroup(of: IncomingEvent?.self) { group in
            group.addTask {
                for await e in stream { return e }
                return nil
            }
            group.addTask {
                try await Task.sleep(for: .seconds(3))
                return nil
            }
            let result = try await group.next() ?? nil
            group.cancelAll()
            return result
        }

        let received = try #require(event)
        #expect(received.dstPort == port)
        #expect(received.action == .attempt)
        #expect(received.proto == .tcp)
        #expect(received.srcIP == "127.0.0.1")
    }

    /// Minimal TCP connection using POSIX sockets (no dependencies).
    private func connectTCP(host: String, port: Int) throws {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        #expect(fd >= 0)
        defer { close(fd) }

        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = in_port_t(UInt16(port).bigEndian)
        inet_pton(AF_INET, host, &addr.sin_addr)

        let result = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        #expect(result == 0)
    }
}
