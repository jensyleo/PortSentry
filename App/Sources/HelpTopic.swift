import Foundation

/// One page of the Help window — a sidebar of topics rather than one long
/// scrolling page, so a question has a place to be looked up (searchable
/// sidebar + term rows for enumerable settings/actions).
struct HelpTopic: Identifiable, Hashable {
    let id: String
    let title: String
    let symbol: String
    let sections: [HelpSection]

    static func == (lhs: HelpTopic, rhs: HelpTopic) -> Bool { lhs.id == rhs.id }
    func hash(into hasher: inout Hasher) { hasher.combine(id) }
}

struct HelpSection: Identifiable, Hashable {
    let id = UUID()
    var heading: String?
    var paragraphs: [String] = []
    var rows: [Row] = []

    struct Row: Identifiable, Hashable {
        let id = UUID()
        let term: String
        let detail: String
        /// A quiet tag beside the term — e.g. "Off by default".
        var note: String?
    }
}

enum HelpLibrary {
    static let topics: [HelpTopic] = [
        HelpTopic(id: "what-it-does", title: "What Port Sentry does", symbol: "sparkles", sections: [
            HelpSection(paragraphs: [
                "Port Sentry monitors inbound network activity and reports every incoming TCP connection attempt toward any port, whether or not a service is listening — enriched with the service name, reverse-DNS host, source IP category, and the owning process, PID and user.",
                "Inbound TCP attempts (SYN), UDP datagrams and ICMP requests are reported. Replies to this Mac's own outbound traffic are never shown. ICMP requests aimed at this Mac (ping, timestamp, address-mask) are reported too. Each one is marked Accepted, Rejected or No response according to how this Mac answered; a ping is Accepted when this Mac sends an echo reply and No response otherwise.",
                "Traffic originated by this machine itself, and loopback traffic, are filtered out on purpose.",
            ]),
        ]),
        HelpTopic(id: "getting-started", title: "Getting started", symbol: "play.circle", sections: [
            HelpSection(heading: "Install the capture helper (once)", paragraphs: [
                "Capturing raw packets needs root, isolated in a small privileged daemon (`portsentryd`) that only Port Sentry can talk to — the app itself never runs as root. Press Start, or open Settings ▸ Capture, and click \"Install helper…\". macOS shows its native administrator-password dialog once; afterwards the app connects automatically, even after a reboot.",
                "If the app was rebuilt with a newer daemon than the one installed, the status bar and Settings ▸ Capture show \"Update helper…\" instead — the capture/filtering logic lives in the daemon, so rebuilding the app alone doesn't change its behavior until the daemon is redeployed.",
            ]),
            HelpSection(heading: "Generate a test event", paragraphs: [
                "Press Start, then connect from another host on the network, e.g. \"nc <this-mac-ip> 22\" — traffic from this Mac itself is filtered out, so testing from the same machine won't show anything.",
            ]),
        ]),
        HelpTopic(id: "source-destination", title: "Reading source & destination", symbol: "arrow.left.arrow.right", sections: [
            HelpSection(paragraphs: [
                "Source and destination are shown relative to the traffic direction. Since all traffic in this phase is inbound:",
            ]),
            HelpSection(rows: [
                .init(term: "Source", detail: "The remote/external host that started the connection — its IP is the external address, and its port is usually the remote ephemeral (high) port."),
                .init(term: "Destination", detail: "This Mac. The destination port is the port being targeted here (e.g. 22 for an inbound SSH attempt), not the high port that originates the connection — the Service name is derived from this port."),
            ]),
            HelpSection(paragraphs: [
                "Because Phase 1 only reports inbound SYNs (without ACK), this is reliable: a SYN-ACK reply to this Mac's own outbound connection is never mistaken for an inbound attempt, and outbound packets are never captured at all — the kernel BPF device is set to return received packets only.",
            ]),
        ]),
        HelpTopic(id: "notifications", title: "Alerts & notifications", symbol: "bell", sections: [
            HelpSection(paragraphs: [
                "Settings ▸ Alerts lets you choose which fields appear in each notification (per-field toggle) and drag to reorder them. A field with no data for a given event (e.g. no resolved service, host, or process) is omitted rather than shown empty.",
                "Every connection is recorded in the table; notifications are filtered so they never flood the screen. Settings ▸ Alerts ▸ Rules has three layers: (1) which sources and ports may notify at all — any source, only outside or only inside your network, only chosen ports, never other ports; (2) a repeat cooldown, 3 seconds by default — the same source, port and protocol seen again inside the interval is recorded but not notified; (3) a burst guard, 5 notifications per 10 seconds by default — a port scan cannot produce more than a few banners. The next notification reports how many repeats or other attempts were held back.",
                "Each notification is removed automatically after 5 seconds if not interacted with, so they don't pile up in Notification Center.",
            ]),
            HelpSection(heading: "Ignored IPs", paragraphs: [
                "Settings ▸ Capture ▸ Ignored IPs suppresses events from IPs you don't want to hear about — supports an exact IP, a wildcard (192.168.1.*), or a range (192.168.1.10-192.168.1.50, or the last-octet shorthand 192.168.1.10-50).",
            ]),
        ]),
        HelpTopic(id: "icon-window", title: "Icon & window", symbol: "menubar.rectangle", sections: [
            HelpSection(paragraphs: [
                "Settings ▸ General ▸ Icon controls where Port Sentry shows its icon: the Dock, the menu bar, both, or neither. In menu-bar-only or no-icon mode, closing the window keeps the app running in the background with no Dock icon; reopen it from the menu-bar item (if any) or by launching the app again.",
                "Only one window and one running instance are allowed at a time — launching a second copy focuses the existing one.",
            ]),
        ]),
        HelpTopic(id: "uninstall", title: "Uninstall", symbol: "trash", sections: [
            HelpSection(paragraphs: [
                "Settings ▸ General ▸ Uninstall (also \"Uninstall…\" in the menu-bar menu) offers three choices: App and Helper removes everything — the privileged helper, the local history, preferences and Privacy permissions — then moves the app to the Trash; App Only does the same but leaves the capture helper installed; Helper Only removes just the capture daemon. Removing the helper asks for your administrator password.",
            ]),
        ]),
        HelpTopic(id: "privacy", title: "Privacy", symbol: "hand.raised", sections: [
            HelpSection(paragraphs: [
                "Port Sentry reads packet metadata on this machine and stores it in a local SQLite database. There is no telemetry.",
                "One caveat: reverse-DNS lookups on inbound source IPs (the \"Host\" field) go through the system's configured DNS resolver, same as any hostname lookup — this can reach a DNS server outside the machine, including over the internet for public IPs.",
            ]),
        ]),
        HelpTopic(id: "license", title: "License", symbol: "doc.text", sections: [
            HelpSection(paragraphs: [
                "Port Sentry is free software under the GNU General Public License, version 3. It is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY.",
            ]),
        ]),
    ]
}
