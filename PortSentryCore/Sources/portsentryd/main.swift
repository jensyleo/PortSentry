import Foundation
import PortSentryCore
import OSLog

// Port Sentry privileged daemon.
//
// Runs as root (via LaunchDaemon). Captures inbound attempts via BPF and
// broadcasts them as JSON lines over a local Unix socket. The capture capability
// NEVER leaves this process: the app only receives already-parsed metadata.
//
// Arguments:
//   --uid <n>          UID owner of the socket (only that user can connect).
//   --interface <if>   Capture only this interface (default: every active one; the app
//                      can change the choice over the socket).

// A client that disconnects mid-write must not terminate the daemon (SIGPIPE).
signal(SIGPIPE, SIG_IGN)

let logger = Logger(subsystem: "com.jensyleo.portsentry", category: "daemon")

func argValue(_ name: String) -> String? {
    let args = CommandLine.arguments
    guard let i = args.firstIndex(of: name), i + 1 < args.count else { return nil }
    return args[i + 1]
}

let ownerUID: uid_t? = argValue("--uid").flatMap { UInt32($0) }
let interface: String? = argValue("--interface")

// Socket server, verifying that the client is the PortSentry app.
let server = LocalSocketServer(
    path: HelperProtocol.socketPath,
    verifyPeer: { fd in HelperProtocol.isAuthorizedClient(fd: fd) }
)

do {
    try server.start(ownerUID: ownerUID)
} catch {
    logger.error("Could not start the socket: \(error.localizedDescription)")
    FileHandle.standardError.write(Data("ERROR socket: \(error.localizedDescription)\n".utf8))
    exit(1)
}

let supervisor = CaptureSupervisor(
    selection: interface.map { CaptureSelection(mode: .selected, names: [$0]) } ?? .automatic)
let encoder = HelperProtocol.encoder()

func sendStatus(_ status: CaptureStatus) {
    guard var data = try? encoder.encode(ControlMessage.status(status)) else { return }
    data.append(0x0A)
    server.broadcast(data)
}
supervisor.onStatus = sendStatus
// The app tells the daemon which interfaces to use (only names of existing interfaces count).
server.onMessage = { line in
    if case .selection(let s)? = try? HelperProtocol.decoder().decode(ControlMessage.self, from: line) {
        supervisor.setSelection(s)
    }
}
server.onConnect = { supervisor.resendStatus() }

let stream = supervisor.start()

// Give it a moment to detect a /dev/bpf open failure on every interface.
try? await Task.sleep(for: .milliseconds(300))
let initial = supervisor.status
if initial.capturing.isEmpty, !initial.failed.isEmpty {
    let err = initial.failed.values.first ?? "unknown"
    logger.error("Capture failed: \(err)")
    FileHandle.standardError.write(Data("ERROR bpf: \(err)\n".utf8))
    server.stop()
    exit(1)
}

logger.info("portsentryd active (uid=\(ownerUID.map(String.init) ?? "any"))")

// Process attribution runs here (root) since it must inspect processes owned
// by other users.
let processLookup = ProcessLookup()

for await event in stream {
    var enriched = event
    if let owner = processLookup.owner(proto: event.proto, port: event.dstPort) {
        enriched = event.enriched(processName: owner.name, pid: owner.pid, user: owner.user)
        // UDP: a listener that stays quiet is the normal case, not a drop — only
        // silence with nobody bound to the port counts as "no response".
        if event.proto == .udp, event.action == .unanswered {
            enriched = enriched.resolved(action: .accepted, detail: "Listening (no reply sent)")
        }
    }
    guard let data = try? encoder.encode(enriched) else { continue }
    var line = data
    line.append(0x0A) // '\n'
    server.broadcast(line)
}

server.stop()
