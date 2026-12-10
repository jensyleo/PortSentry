import Foundation
import PortSentryCore

// Diagnostic tool: captures inbound attempts via BPF and prints them.
// Usage:
//   swift run pscapture            (fails without privileges: verifies the error)
//   sudo .build/debug/pscapture    (live capture: verifies the capture)
//
// Optional argument: interface name (e.g. en0). Without it, the default-route
// interface is used.

let interface: String? = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : nil

let monitor = BPFCaptureMonitor()
let stream = monitor.start(interface: interface)

// Give startup a moment to detect permission errors.
try? await Task.sleep(for: .milliseconds(300))
if let error = monitor.startupError {
    FileHandle.standardError.write(Data(("ERROR: " + error + "\n").utf8))
    exit(1)
}

let ifaceName = interface ?? NetworkInterface.defaultName()
print("Capturing inbound attempts on \(ifaceName). Ctrl-C to exit.\n")
print("TIME      PROTO  SOURCE                      →  DESTINATION")

let formatter = DateFormatter()
formatter.dateFormat = "HH:mm:ss"

for await event in stream {
    let time = formatter.string(from: event.timestamp)
    let src = "\(event.srcIP):\(event.srcPort)"
    let dst = "\(event.dstIP):\(event.dstPort)"
    var line = "\(time)  \(event.proto.rawValue.padding(toLength: 5, withPad: " ", startingAt: 0))  "
        + src.padding(toLength: 26, withPad: " ", startingAt: 0)
        + "→  \(dst)  [\(event.action.rawValue)]"
    if let detail = event.detail { line += "  \(detail)" }
    print(line)
}
