import Foundation
import Network
import OSLog

/// Opens "honeypot" ports with Network Framework and reports each inbound
/// connection attempt as an `IncomingEvent`.
///
/// Known limitation: only ports **not** already in use by another service can be
/// observed. If the port is busy, the listener fails and that port is skipped (a
/// warning is logged). This is the central restriction of "Route A" — it does
/// not see traffic directed at third-party services.
public final class HoneypotMonitor: Sendable {

    private let logger = Logger(subsystem: "com.jensyleo.portsentry", category: "honeypot")
    private let queue = DispatchQueue(label: "com.jensyleo.portsentry.honeypot")

    /// Mutable state protected by `queue`.
    private final class State: @unchecked Sendable {
        var listeners: [NWListener] = []
        var continuation: AsyncStream<IncomingEvent>.Continuation?
        var failedPorts: [(port: Int, proto: NetworkProtocol)] = []
    }
    private let state = State()

    public init() {}

    /// Starts the honeypots defined in the configuration and returns a stream of
    /// connection-attempt events.
    public func start(config: MonitorConfiguration) -> AsyncStream<IncomingEvent> {
        AsyncStream { continuation in
            queue.async { [self] in
                state.continuation = continuation
                for port in config.honeypotTCPPorts {
                    openListener(port: port, proto: .tcp)
                }
                for port in config.honeypotUDPPorts {
                    openListener(port: port, proto: .udp)
                }
            }
            continuation.onTermination = { [self] _ in
                queue.async { self.stopInternal() }
            }
        }
    }

    public func stop() {
        queue.async { [self] in stopInternal() }
    }

    /// Ports that could not be opened (already in use). Useful for the UI.
    public func failedPorts() -> [(port: Int, proto: NetworkProtocol)] {
        queue.sync { state.failedPorts }
    }

    // MARK: - Internal

    private func openListener(port: Int, proto: NetworkProtocol) {
        guard let nwPort = NWEndpoint.Port(rawValue: UInt16(port)) else { return }

        let params: NWParameters = proto == .tcp ? .tcp : .udp
        params.allowLocalEndpointReuse = true

        let listener: NWListener
        do {
            listener = try NWListener(using: params, on: nwPort)
        } catch {
            logger.warning("Could not open honeypot \(proto.rawValue) \(port): \(error.localizedDescription)")
            state.failedPorts.append((port, proto))
            return
        }

        listener.stateUpdateHandler = { [weak self] newState in
            guard let self else { return }
            if case .failed(let error) = newState {
                self.logger.warning("Honeypot \(proto.rawValue) \(port) failed: \(error.localizedDescription)")
                self.queue.async { self.state.failedPorts.append((port, proto)) }
            }
        }

        listener.newConnectionHandler = { [weak self] connection in
            self?.handle(connection: connection, dstPort: port, proto: proto)
        }

        listener.start(queue: queue)
        state.listeners.append(listener)
        logger.info("Honeypot opened \(proto.rawValue) \(port)")
    }

    private func handle(connection: NWConnection, dstPort: Int, proto: NetworkProtocol) {
        let (srcIP, srcPort) = Self.remoteEndpoint(of: connection)
        let (dstIP, _) = Self.localEndpoint(of: connection)

        let event = IncomingEvent(
            srcIP: srcIP,
            srcPort: srcPort,
            dstIP: dstIP.isEmpty ? "0.0.0.0" : dstIP,
            dstPort: dstPort,
            proto: proto,
            action: .attempt,
            severity: .info,   // the DetectionEngine re-classifies
            source: .honeypot
        )
        state.continuation?.yield(event)

        // We serve nothing: accept, record, and close immediately.
        connection.start(queue: queue)
        connection.cancel()
    }

    private func stopInternal() {
        for listener in state.listeners { listener.cancel() }
        state.listeners.removeAll()
        state.continuation?.finish()
        state.continuation = nil
    }

    // MARK: - Endpoint extraction

    static func remoteEndpoint(of connection: NWConnection) -> (ip: String, port: Int) {
        endpointComponents(connection.endpoint)
    }

    static func localEndpoint(of connection: NWConnection) -> (ip: String, port: Int) {
        if let local = connection.currentPath?.localEndpoint {
            return endpointComponents(local)
        }
        return ("", 0)
    }

    private static func endpointComponents(_ endpoint: NWEndpoint) -> (ip: String, port: Int) {
        switch endpoint {
        case let .hostPort(host, port):
            let ip: String
            switch host {
            case .ipv4(let addr): ip = "\(addr)"
            case .ipv6(let addr): ip = "\(addr)"
            case .name(let name, _): ip = name
            @unknown default: ip = "?"
            }
            // Strip the zone/interface suffix (e.g. "%en0") from IPv6.
            let clean = ip.split(separator: "%").first.map(String.init) ?? ip
            return (clean, Int(port.rawValue))
        default:
            return ("?", 0)
        }
    }
}
