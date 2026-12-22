import Foundation
import SystemConfiguration

/// Human-readable names for BSD interface names: `en0` → `en0 (Wi-Fi)`.
public enum InterfaceNames {

    private static let lock = NSLock()
    nonisolated(unsafe) private static var cache: [String: String] = [:]

    /// `en0 (Wi-Fi)`; just the BSD name when the system gives no display name.
    public static func label(for bsdName: String) -> String {
        lock.withLock {
            if let hit = cache[bsdName] { return hit }
            var display: String?
            for iface in (SCNetworkInterfaceCopyAll() as? [SCNetworkInterface]) ?? [] {
                if SCNetworkInterfaceGetBSDName(iface) as String? == bsdName {
                    display = SCNetworkInterfaceGetLocalizedDisplayName(iface) as String?
                    break
                }
            }
            let vpn = ["utun", "ppp", "ipsec"].contains { bsdName.hasPrefix($0) }
            let text = (display ?? (vpn ? "VPN" : nil)).map { "\(bsdName) (\($0))" } ?? bsdName
            cache[bsdName] = text
            return text
        }
    }
}
