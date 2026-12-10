import Foundation
import CBPF

/// Contract between the privileged daemon (`portsentryd`) and the app.
///
/// The daemon captures via BPF (as root) and emits each `IncomingEvent` as a
/// JSON line over a local Unix socket. The app connects as a normal user and
/// only receives event metadata — never the ability to capture.
public enum HelperProtocol {

    /// Path of the daemon's Unix socket.
    public static let socketPath = "/var/run/portsentry.sock"

    /// Install path of the daemon binary.
    public static let daemonInstallPath = "/Library/Application Support/PortSentry/portsentryd"

    /// LaunchDaemon label / plist name.
    public static let launchDaemonLabel = "com.jensyleo.portsentry.helper"

    /// Expected executable-path suffix of the authorized client (the PortSentry app).
    public static let expectedClientSuffix = "PortSentry.app/Contents/MacOS/PortSentry"

    public static func encoder() -> JSONEncoder {
        let e = JSONEncoder()
        e.dateEncodingStrategy = .millisecondsSince1970
        return e
    }

    public static func decoder() -> JSONDecoder {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .millisecondsSince1970
        return d
    }

    /// Verifies that the process connected to `fd` is the PortSentry binary.
    /// Defense in depth: even though the socket is already restricted to the
    /// user, this ensures only the app (not any process of the user) receives
    /// the events.
    public static func isAuthorizedClient(fd: Int32) -> Bool {
        let pid = cbpf_peer_pid(fd)
        guard pid > 0 else { return false }
        var buf = [CChar](repeating: 0, count: 4096)
        let n = cbpf_pid_path(Int32(pid), &buf, Int32(buf.count))
        guard n > 0 else { return false }
        let path = buf.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }
        return path.hasSuffix(expectedClientSuffix)
    }
}
