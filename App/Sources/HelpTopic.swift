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
                "Port Sentry monitors inbound network activity and reports what reaches this Mac: TCP connection attempts, UDP datagrams and ICMP messages, toward any port, whether or not a service is listening — enriched with the service name, reverse-DNS host, source IP category, the interface it arrived on, and the owning process, PID and user.",
                "Every attempt is marked Accepted, Rejected or No response according to how this Mac actually answered it (see \"Accepted, Rejected, No response\").",
                "Replies to this Mac's own outbound traffic are never shown, and neither is traffic this machine originates itself or loopback traffic.",
            ]),
        ]),
        HelpTopic(id: "getting-started", title: "Getting started", symbol: "play.circle", sections: [
            HelpSection(heading: "Install the capture helper (once)", paragraphs: [
                "Capturing raw packets needs root, isolated in a small privileged daemon (`portsentryd`) that only Port Sentry can talk to — the app itself never runs as root. Press Start, or open Settings ▸ Capture, and click \"Install helper…\". macOS shows its native administrator-password dialog once; afterwards the app connects automatically, even after a reboot.",
                "If the app was rebuilt with a newer daemon than the one installed, the status bar and Settings ▸ Capture show \"Update helper…\" instead — the capture/filtering logic lives in the daemon, so rebuilding the app alone doesn't change its behavior until the daemon is redeployed.",
            ]),
            HelpSection(heading: "Generate a test event", paragraphs: [
                "Press Start, then reach this Mac from another host on the network — \"nc -z <this-mac-ip> 22\" for TCP, \"nc -u -z <this-mac-ip> 5000\" for UDP, \"ping <this-mac-ip>\" for ICMP. Traffic from this Mac to itself never leaves the machine, so testing from the same Mac won't show anything.",
            ]),
        ]),
        HelpTopic(id: "source-destination", title: "Reading source & destination", symbol: "arrow.left.arrow.right", sections: [
            HelpSection(paragraphs: [
                "Source and destination are shown relative to the traffic direction. Everything listed is inbound:",
            ]),
            HelpSection(rows: [
                .init(term: "Source", detail: "The remote/external host that started the connection — its IP is the external address, and its port is usually the remote ephemeral (high) port."),
                .init(term: "Destination", detail: "This Mac. The destination port is the port being targeted here (e.g. 22 for an inbound SSH attempt), not the high port that originates the connection — the Service name is derived from this port."),
            ]),
            HelpSection(paragraphs: [
                "Replies to this Mac's own outbound traffic are recognised and left out: a SYN-ACK answering a connection this Mac started, or a UDP datagram coming back from the address and port this Mac just talked to, is never mistaken for an inbound attempt. ICMP has no ports, so its Source column shows only the address and Dst port shows a dash.",
            ]),
        ]),
        HelpTopic(id: "reading-table", title: "Reading the table", symbol: "tablecells", sections: [
            HelpSection(heading: "Colors", paragraphs: [
                "Each row is tinted by its protocol: TCP blue, UDP teal, ICMP violet — the same hues as the notification icons. A warning row (for example a scan probe) is orange and a critical one red, whatever the protocol, so they stand out. The toolbar's Color legend button shows the key.",
                "The dot in the State column shows how this Mac answered: green Accepted, red Rejected, gray No response, plain Attempt for informational messages.",
            ]),
            HelpSection(heading: "Columns", rows: [
                .init(term: "Time", detail: "When the attempt arrived."),
                .init(term: "Source", detail: "The remote address and port (just the address for ICMP)."),
                .init(term: "Destination IP / Dst port", detail: "This Mac and the targeted port (a dash for ICMP)."),
                .init(term: "Proto", detail: "TCP, UDP or ICMP."),
                .init(term: "Interface", detail: "The network interface the packet arrived on, e.g. en0 (Wi-Fi). Port Sentry captures on every interface that has an address (Settings ▸ General ▸ Network interfaces lists them and can limit the choice to the default route or to ones you tick), so this tells Wi-Fi, an Ethernet adapter and a VPN apart. Rows recorded before this column existed show a dash."),
                .init(term: "Flags", detail: "The TCP flags of the captured packet (SYN, FIN+PSH+URG…). Dash for UDP and ICMP."),
                .init(term: "ICMP type", detail: "For ICMP, the type number and name, e.g. \"8 · ICMP echo request (ping)\"."),
                .init(term: "Service", detail: "The service usually found on the destination port."),
                .init(term: "Host", detail: "Reverse-DNS name of the source, when it resolves."),
                .init(term: "Process", detail: "The local process (and PID) bound to the targeted port, when there is one."),
                .init(term: "State", detail: "Accepted, Rejected, No response or Attempt."),
            ]),
            HelpSection(heading: "Sorting, selecting and copying", paragraphs: [
                "Double-click the divider at the right edge of a column header to fit that column to its widest content. Click a column header to sort by it; click again to reverse. Sorting is off until you click, and then the table is no longer newest-first. Select several rows with Shift or Command, then right-click for Copy Row (tab-separated, ready for a spreadsheet), Copy Source IP, Copy Destination Port, or Ignore the source IP.",
            ]),
            HelpSection(heading: "Details sidebar", paragraphs: [
                "Click a row to see everything known about it in the sidebar on the right: protocol and state, time, interface, the remote source (address, port, host, IP category), this Mac's destination (address, port, service), the local process (name, PID, user), the TCP flags or the ICMP type, and the detail text. Everything can be selected and copied, and Copy details puts a plain-text summary on the clipboard. The toolbar's Inspector button shows or hides the sidebar.",
            ]),
            HelpSection(heading: "Choosing and moving columns", paragraphs: [
                "Right-click the table header, or use the toolbar's Columns menu, to show or hide any column; drag a header to move it. The choice is remembered. Columns ▸ Reset Columns restores the default layout.",
            ]),
        ]),
        HelpTopic(id: "states", title: "States and notifications", symbol: "checkmark.seal", sections: [
            HelpSection(paragraphs: [
                "Port Sentry does not guess whether a port is open: it watches what this Mac sends back and pairs each attempt with its answer. The helper also sees the packets this Mac sends, which is what makes this possible.",
                "A row's State says what happened to the packet. The notification a banner belongs to says which situation it is; every situation can be switched off and given its own icon in Settings ▸ Notifications.",
            ]),
            HelpSection(heading: "States in the table", rows: [
                .init(term: "Accepted (green)", detail: "This Mac took the packet. TCP: it answered the SYN with SYN+ACK. UDP: it sent a reply, or a process is bound to the port. ICMP: it sent the echo reply."),
                .init(term: "Rejected (red)", detail: "This Mac actively refused: nothing listens there. TCP: it answered RST. UDP: it answered with ICMP port unreachable. ICMP is never Rejected because it has no port."),
                .init(term: "No response (gray)", detail: "This Mac stayed silent: nothing was sent back within 1.5 seconds for TCP and 2 seconds for UDP and ICMP. Typical of stealth mode or a firewall drop; for UDP it can also mean nobody listens. macOS never answers ICMP timestamp or address-mask requests, so those always end here."),
                .init(term: "Attempt", detail: "The packet arrived and no answer is expected or known: informational ICMP (errors, redirects, router and neighbor discovery) and rows saved before states existed."),
                .init(term: "Scan probe (orange)", detail: "A TCP packet with flags no real connection uses: NULL (no flags), FIN, XMAS (FIN+PSH+URG) or SYN+FIN. Raised as a warning."),
                .init(term: "Port Scan (orange)", detail: "One address touched many different ports in a short time. Settings ▸ Alerts sets how many ports and over how long. Not active yet: only Simulate shows it."),
                .init(term: "Flood (orange)", detail: "Too many attempts per second. Settings ▸ Alerts sets the threshold. Not active yet: only Simulate shows it."),
                .init(term: "Blocked (orange)", detail: "The macOS application firewall dropped the connection before any app saw it. Read from the firewall log. Not active yet: only Simulate shows it."),
            ]),
            HelpSection(heading: "Notifications, by module", rows: [
                .init(term: "TCP", detail: "Connection Accepted, Connection Rejected, No Response and Scan Probe — the four outcomes of an inbound SYN."),
                .init(term: "UDP", detail: "Connection Accepted, Connection Rejected and No Response — the outcomes of an inbound datagram. More datagrams of the same stream within 30 seconds add no extra rows."),
                .init(term: "ICMP", detail: "Ping Answered (this Mac sent the echo reply), Ping Unanswered (a request — ping, timestamp, information or address mask — got no answer) and ICMP Message (informational: errors, redirects, discovery chatter; nothing was asked of this Mac). Which ICMP types can notify is chosen in the ICMP module and in Settings ▸ Capture (the same list)."),
                .init(term: "Detections", detail: "Port Scan, Connection Flood and Blocked by the Firewall — patterns found across many packets rather than answers to one. They are not connected to live traffic yet: only Simulate and Preview show them."),
            ]),
            HelpSection(paragraphs: [
                "A repeated attempt (the same remote address and port) is folded into one row while its answer is pending. Turning a notification off only silences its banner; the row is still recorded in the table.",
            ]),
        ]),
        HelpTopic(id: "what-is-recorded", title: "Choosing what is recorded", symbol: "line.3.horizontal.decrease.circle", sections: [
            HelpSection(heading: "Broadcast and multicast", paragraphs: [
                "Settings ▸ Capture ▸ Ignore broadcast and multicast traffic has a Broadcast and a Multicast checkbox for each of TCP, UDP and ICMP, all checked by default. Broadcast is traffic to 255.255.255.255 or to your network's broadcast address (for example 192.168.1.255); multicast is traffic to a group address (224.0.0.0/4, ff00::/8). Both are device-discovery chatter — mDNS, SSDP, NetBIOS, media servers announcing themselves — not connections aimed at this Mac. Uncheck a box to record that kind. Rows already saved are kept.",
            ]),
            HelpSection(heading: "ICMP types", paragraphs: [
                "Settings ▸ Capture ▸ ICMP types to record lists every kind of ICMP message with its type numbers (echo request 8 / IPv6 128, timestamp 13, destination unreachable 3…). Requests aimed at this Mac are on by default; replies, errors, redirects and discovery messages are off. Record all types turns everything on, Defaults restores the original choice.",
            ]),
            HelpSection(heading: "Making alerts hard to miss", paragraphs: [
                "Banners carry how serious they are. Settings ▸ Appearance ▸ Banner styles gives each level its own outline colour and a Stay until closed option; out of the box accepted connections get a green outline (Connected / back to normal), rejected ones red (Gone / switched off), no response and informational messages gray, warnings (scan probes, floods) orange, and critical alerts a red outline and stay on screen until closed. Port Sentry plays no sound unless you pick one there. Settings ▸ Appearance also sets the corner, size, text size, background, themes, quiet hours and an optional grouping of bursts.",
                "Click a banner to bring the window forward with that event selected and its details open.",
                "Settings ▸ History lists the banners that were shown, newest first, for as many days as you choose, so nothing missed while away is lost. It can be switched off, which also empties it.",
            ]),
            HelpSection(heading: "Ignored IPs", paragraphs: [
                "Settings ▸ Capture ▸ Ignored IPs drops everything from the addresses you list.",
            ]),
        ]),
        HelpTopic(id: "notifications", title: "Alerts & notifications", symbol: "bell", sections: [
            HelpSection(paragraphs: [
                "Settings ▸ Notifications is laid out like a list of modules — TCP, UDP, ICMP and Detections — beside the selected one's settings. The Profiles picker at the top (Minimal, Recommended, All, Custom) switches whole groups of notifications on or off. The switch beside a module silences all of its banners; the table still records them. Its Notifications tab lists each notification it can raise (accepted, rejected, no response, scan probe…) with a checkbox, a Simulate button, and the fields each banner shows (chosen per module, with a per-field toggle and drag to reorder; a field with no data for an event is omitted; ICMP also lists the types that can notify). Its Icons tab gives every notification, and the module itself, its own icon: pick a symbol, a picture of your own, or reset to the default. The pencil in Settings ▸ Preview jumps to a notification's icon and highlights it. Settings ▸ Preview shows real banners for each situation of each module.",
                "The icon's background is the protocol — blue for TCP, teal for UDP, violet for ICMP — and the badge in its corner is the state: a green check (accepted), a red cross (rejected), gray dots (no response), an orange exclamation mark (scan probe) or a gray \"i\" (informational ICMP). Detections use an orange shield with their own symbol.",
                "Every connection is recorded in the table; notifications are filtered so they never flood the screen. Settings ▸ Alerts ▸ Rules has three layers: (1) which sources and ports may notify at all — any source, only outside or only inside your network, only chosen ports, never other ports; (2) a repeat cooldown, 3 seconds by default — the same source, port and protocol seen again inside the interval is recorded but not notified; (3) a burst guard, 5 notifications per 10 seconds by default — a port scan cannot produce more than a few banners. The next notification reports how many repeats or other attempts were held back.",
                "Each notification is removed automatically after 5 seconds if not interacted with (except those set to stay until closed), so they don't pile up in Notification Center.",
            ]),
            HelpSection(heading: "Ignored IPs", paragraphs: [
                "Settings ▸ Capture ▸ Ignored IPs suppresses events from IPs you don't want to hear about — supports an exact IP, a wildcard (192.168.1.*), or a range (192.168.1.10-192.168.1.50, or the last-octet shorthand 192.168.1.10-50).",
            ]),
        ]),
        HelpTopic(id: "testing", title: "Testing with traffic", symbol: "checklist", sections: [
            HelpSection(paragraphs: [
                "This page teaches you to check that Port Sentry sees and reports every kind of inbound traffic. You will send a small packet from a second computer and watch what appears in the table and in the banner. Nothing here changes your Mac.",
            ]),
            HelpSection(heading: "Before you start", rows: [
                HelpSection.Row(term: "A second computer", detail: "A Mac or Linux machine on the same network. A Mac never captures its own traffic, so tests sent from itself show nothing.", note: "Required"),
                HelpSection.Row(term: "This Mac's IP address", detail: "Find it in System Settings > Network. In the commands below, replace <ip> with it.", note: "Required"),
                HelpSection.Row(term: "Helper and monitoring", detail: "Settings > Capture must say the helper is installed, and the toolbar must show the monitor as running.", note: "Required"),
                HelpSection.Row(term: "nmap and nping", detail: "On the second Mac run: brew install nmap. They send the special packets (scans, odd ICMP types).", note: "For scans and ICMP"),
            ]),
            HelpSection(heading: "How to read each test", paragraphs: [
                "Every test below has three parts: what it simulates, the command you type on the second computer, and what Port Sentry should show. A new row appears in the table within a second or two, and a banner appears if notifications are on for that module. If you see nothing, go to \"If a test shows nothing\" at the end.",
                "Colors tell you the result at a glance: the icon background is the protocol (blue TCP, teal UDP, violet ICMP), and the badge or outline is the state (green accepted, red rejected, gray no response or information, orange warning).",
            ]),
            HelpSection(heading: "1. TCP", rows: [
                HelpSection.Row(term: "Accepted connection", detail: "Simulates someone reaching a service you run. First, on THIS Mac, open a listener: nc -l 8000. Then, on the second computer: nc -z <ip> 8000. Expect a green check, green outline.", note: "Start here"),
                HelpSection.Row(term: "Rejected connection", detail: "Simulates someone knocking on a closed port. On the second computer: nc -z <ip> 8999. Nobody listens on 8999, so the Mac refuses. Expect a red cross, red outline."),
                HelpSection.Row(term: "No response", detail: "Simulates a Mac that stays silent. Turn on Stealth mode (System Settings > Network > Firewall > Options), then on the second computer: nc -z -w 3 <ip> 8999. Expect gray dots, gray outline. Turn Stealth mode off afterwards.", note: "Needs a setting"),
                HelpSection.Row(term: "Scan probes (NULL, FIN, XMAS)", detail: "Simulates an attacker mapping your ports with unusual packets. On the second computer: sudo nmap -sN -p 20-30 -Pn <ip> (then -sF, then -sX). Expect an orange exclamation mark and an orange outline, one row per probe.", note: "Needs nmap"),
                HelpSection.Row(term: "Full scans", detail: "Simulates a port sweep. On the second computer: nmap -sT -p 1-1024 <ip> and sudo nmap -sS -p 1-1024 <ip>. Expect many rows, mostly rejected; the banners are limited by the burst guard so they do not flood the screen.", note: "Many rows"),
            ]),
            HelpSection(heading: "2. UDP", rows: [
                HelpSection.Row(term: "Accepted", detail: "On THIS Mac open a UDP listener: nc -u -l 9000. On the second computer: echo hi | nc -u -w 2 <ip> 9000. Expect a green check on a teal icon."),
                HelpSection.Row(term: "Rejected", detail: "On the second computer: echo hi | nc -u -w 2 <ip> 9998 (closed port). The Mac answers that the port is unreachable. Expect a red cross on teal."),
                HelpSection.Row(term: "No response", detail: "Stealth mode on, then echo hi | nc -u -w 2 <ip> 9998. Expect gray dots on teal.", note: "Needs a setting"),
            ]),
            HelpSection(heading: "3. ICMP", paragraphs: [
                "ICMP carries control messages such as ping. Each type has its own name in the Details column. The commands use nping; the number is the ICMP type.",
            ], rows: [
                HelpSection.Row(term: "Ping (echo request, type 8)", detail: "ping -c 2 <ip>. Expect a violet icon; answered, or gray dots if Stealth mode is on."),
                HelpSection.Row(term: "Timestamp, information, address mask (13, 15, 17)", detail: "sudo nping --icmp --icmp-type 13 -c 1 <ip> (then 15, then 17). Scanners use these to fingerprint a Mac; macOS does not answer. Expect a violet icon with a gray i badge."),
                HelpSection.Row(term: "Destination unreachable, time exceeded, redirect, router (3, 11, 5, 10)", detail: "sudo nping --icmp --icmp-type 3 -c 1 <ip> (then 11, 5, 10). Expect the same violet icon with a gray i badge and the type's name in Details."),
                HelpSection.Row(term: "IPv6", detail: "ping6 <ipv6-address> and sudo nping -6 --icmp --icmp-type 128 <ipv6-address>. Expect the same icons with IPv6 addresses. Neighbor discovery appears by itself on any IPv6 network."),
            ]),
            HelpSection(heading: "Everything in one go", paragraphs: [
                "If you have the source repository, two scripts run the whole list for you. On the second computer: Scripts/live-traffic.sh <ip>. It runs scenarios T01 to T16 with a pause between each and prints a start time. Then, on this Mac: Scripts/verify-live.sh <second-computer-ip> <start-time>. It prints PASS, FAIL or SKIP for every scenario. Scripts/run-tests.sh runs the automatic tests of the app itself.",
            ]),
            HelpSection(heading: "If a test shows nothing", rows: [
                HelpSection.Row(term: "The row never appears", detail: "Check that the helper is installed and monitoring is on, that the second computer can reach <ip> (try ping), and that Settings > Capture is not ignoring that source or hiding broadcast or private traffic."),
                HelpSection.Row(term: "The row appears but no banner", detail: "The module may be off or silenced in Settings > Notifications, the repeat cooldown (3 seconds) may be holding it back, or the burst guard may have limited the banners. The table always records it."),
                HelpSection.Row(term: "Rows show the wrong interface", detail: "Settings > General > Network interfaces chooses which interfaces are captured. Add the one your second computer uses."),
            ]),
            HelpSection(heading: "What is not detected yet", paragraphs: [
                "ACK, Window and Maimon scans, IPv4 fragments, IPv6 extension headers, ARP and other IP protocols are not captured yet, so tests for them will show nothing. Port Scan and Connection Flood detections only appear with the Simulate button for now.",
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
