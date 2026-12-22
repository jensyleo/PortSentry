# PortSentry

A native macOS app that **monitors inbound network activity in near real time**
and reports every incoming **TCP** connection attempt toward **any port**,
whether or not a service is listening. Built from scratch with modern
Apple-native technologies. 

> Original work. Built and tested on **macOS 26 (Tahoe), Apple Silicon
> (M-series)**. Minimum deployment target: **macOS 26 (Tahoe)**. The
> `PortSentryCore` engine package stays broadly portable (macOS 15+).

---

![Port Sentry showing inbound SSH attempts and a notification banner](Screenshots/main-window.png)

*Addresses are masked in this screenshot.*

## Download

Prebuilt `.dmg` and `.zip` (Release build, ad-hoc signed, not notarized — macOS
shows a Gatekeeper warning on first launch) are attached to each
[GitHub Release](https://github.com/jensyleo/PortSentry/releases).

## Status

🚧 **Basic phase — working.** Reports inbound **TCP** connection attempts, **UDP**
datagrams and **ICMP** requests.

| Component | State |
|---|---|
| `PortSentryCore` — engine (model, packet parser, BPF capture, SQLite store, IPC) | ✅ Done, 89 unit tests green |
| `portsentryd` — privileged capture daemon (root, via LaunchDaemon) | ✅ Done |
| `pscapture` — headless diagnostic CLI | ✅ Done |
| SwiftUI app (live table, status, filters, settings, CSV/JSON export, notifications) | ✅ Done |
| Detection engine (port scan / flood), firewall-block events, honeypot | 🅿️ Parked for a later phase (code present, not in the active pipeline) |

See the [CHANGELOG](CHANGELOG.md) for the detailed history.

## What it reports

For every inbound attempt, PortSentry enriches the raw packet with:

- Source IP · Source port · Destination IP · Destination port
- Protocol (TCP, UDP and ICMP)
- **Interface** the packet arrived on (e.g. `en0 (Wi-Fi)`)
- Timestamp · Direction · **Event state** — *Accepted* (this Mac answered SYN+ACK), *Rejected* (answered RST) or *No response* (no answer: firewall drop or stealth mode)
- **Service name** for the destination port (e.g. `SSH`, `HTTPS`)
- **Reverse-DNS host** for the source IP (resolved asynchronously, cached)
- **Source IP category** (LAN, Loopback, Link-local, Multicast, Public, …)
- **TCP flags** (SYN, ACK, RST…); scan probes (NULL, XMAS, FIN, SYN+FIN,
  SYN+RST) are reported as warnings
- **Owning process, PID and user** listening on the destination port (resolved
  by the privileged daemon via `libproc`)

**Color coding.** Table rows are tinted by protocol — TCP blue, UDP teal, ICMP violet, the hues of the notice icons — with warnings in orange and critical rows in red; the State dot shows how this Mac answered (green Accepted, red Rejected, gray No response). A toolbar Color legend explains it.

**Sorting and copying.** Double-click a column divider to fit the column to its content. Click a column header to sort. Right-click a selection to copy rows as tab-separated text, copy the source IP or destination port, or ignore the source IP.

**Details sidebar.** Click a row to see everything about it in the inspector on the right — connection, remote source, destination, local process, TCP flags or ICMP type — and copy it as text. The toolbar's Inspector button shows or hides it.

**Alerts that get noticed.** Banners carry their severity: the outline shows the state — accepted green, rejected red, no response gray, warnings (scan probes, floods) orange — and critical ones get a dark red outline and stay until closed — all adjustable under Settings ▸ Appearance ▸ Banner styles. Clicking a banner brings the window forward with that event selected, and Settings ▸ History keeps the banners that were shown.

**Settings ▸ Notifications** is laid out like a list of modules — TCP, UDP, ICMP and Detections — beside the selected one's settings. A **Profiles** picker (Minimal, Recommended, All, Custom) switches whole groups of notifications on or off; the switch beside a module silences all of its banners (the table still records them). Each module has two tabs: **Notifications** (a checkbox per notification, a simulator, the fields each banner carries — per module, with per-field toggles and drag to reorder — and, for ICMP, the types that can notify) and **Icons** (every notification and the module itself can use a symbol, a picture of your own, or the default). **Settings ▸ Preview** shows every notification as a real banner, one button per situation. **Settings ▸ Alerts** sets the notification **rules** (repeat cooldown, burst guard, local vs. outside sources, only/never specific ports); fields with no data for a given event (e.g. no resolved service or process) are omitted rather than shown empty.

Traffic originated by the machine itself and loopback is filtered out on
purpose.

### States

A row's **State** says what happened to the packet; a banner's notification says which of the situations below it is. The table's State dot is green for Accepted, red for Rejected, gray for No response, and orange for the detections.

| State | Protocols | Meaning | How it is decided |
|---|---|---|---|
| **Accepted** | TCP, UDP, ICMP | This Mac took the packet. | TCP: it answered the SYN with SYN+ACK. UDP: it sent a reply, or a process is bound to the port. ICMP: it sent the echo reply. |
| **Rejected** | TCP, UDP | This Mac actively refused. Nothing listens there. | TCP: it answered with RST. UDP: it answered with ICMP port unreachable. ICMP is never Rejected: it has no port. |
| **No response** | TCP, UDP, ICMP | This Mac stayed silent. | Nothing was sent back: 1.5 s for TCP, 2 s for UDP and ICMP. Typical of the firewall's stealth mode or a dropped packet; for UDP also "nobody listens". macOS never answers ICMP timestamp or address-mask requests, so those always end here. |
| **Attempt** | TCP, ICMP | The packet arrived and no answer is expected or known. | Informational ICMP (errors, redirects, discovery) and rows saved before states existed. |
| **Scan probe** | TCP | A packet with flags no real connection uses: NULL (no flags), FIN, XMAS (FIN+PSH+URG), SYN+FIN. | Recognised from the TCP flags. Raised as a warning (orange). |
| **Port Scan** | any | One address touched many different ports in a short time. | A detection over many packets; Settings ▸ Alerts sets the number of ports and the window. **Not active yet: only Simulate shows it.** |
| **Flood** | any | Too many attempts per second. | A detection over many packets; Settings ▸ Alerts sets the threshold. **Not active yet: only Simulate shows it.** |
| **Blocked** | any | The macOS application firewall dropped the connection before any app saw it. | Read from the firewall log. **Not active yet: only Simulate shows it.** |

Each of those situations is a notification of its own, listed per module in Settings ▸ Notifications:

| Module | Notifications |
|---|---|
| TCP | Connection Accepted, Connection Rejected, No Response, Scan Probe |
| UDP | Connection Accepted, Connection Rejected, No Response |
| ICMP | Ping Answered (Accepted), Ping Unanswered (No response), ICMP Message (informational: errors, redirects, router and neighbor discovery) |
| Detections | Port Scan, Connection Flood, Blocked by the Firewall |

The three Detections are not connected to live traffic yet (planned for 2.0): their settings and icons exist, and only **Simulate** and **Preview** show them.

### Notification model

Every connection is recorded; notifications are filtered so they never flood
the screen. Three layers (Settings ▸ Alerts ▸ Rules):

1. **Rules** — notify for any source, only outside or only inside your network,
   only for chosen ports, never for others.
2. **Repeat cooldown** (default 3 s) — the same source + port + protocol seen
   again inside the interval (SYN retransmits, retries) is recorded but not
   notified.
3. **Burst guard** (default 5 per 10 s) — a port scan cannot produce more than a
   few banners; the next notification reports how many attempts were held back.

### Reading source & destination

Source and destination are shown **relative to the traffic direction**. Since
all traffic in this phase is **inbound**:

- **Source** is the remote/external host that started the connection — its IP is
  the external address, and its port is usually the remote *ephemeral* port.
- **Destination** is this Mac — the **destination port is the port being
  targeted here** (e.g. `22` for an inbound SSH connection), not the high port
  that originates the connection. The **service name is derived from the
  destination port**.

**TCP:** only **inbound SYNs (without ACK)** are reported — genuine connection
attempts initiated from outside. Replies to this Mac's own outbound connections
are SYN-ACKs and are ignored. Each attempt is settled by what this Mac sends
back: SYN+ACK (*Accepted*), RST (*Rejected*) or nothing within 1.5 s (*No
response*).

**UDP:** the capture also sees the packets this Mac sends, which is how a
genuine inbound datagram is told apart from a reply to this Mac's own traffic
(DNS, QUIC, NTP…): a datagram from the remote address and port a local port
just talked to is a reply and is not reported. Multicast and broadcast
discovery chatter (mDNS, SSDP…) can be ignored — broadcast and multicast separately for TCP, UDP and ICMP — in **Settings ▸ Capture ▸ Ignore broadcast and multicast traffic** (all on by default). An inbound datagram is settled as
*Accepted* when this Mac answers or something is bound to the port, *Rejected*
when this Mac sends an ICMP "port unreachable", and *No response* otherwise.
More datagrams of the same stream within 30 s add no extra rows.

**Interfaces:** capture runs on every interface that has an address — Wi-Fi, Ethernet, USB or Thunderbolt adapters, VPN tunnels — and follows them as they come and go; **Settings ▸ General ▸ Network interfaces** shows each one's state and can limit capture to the ones you choose. The Interface column and the notifications say where a packet arrived.

**ICMP:** every message is seen and **Settings ▸ Capture ▸ ICMP types to record** picks which kinds are kept: echo request (ping), echo reply, timestamp, information and address-mask requests, destination unreachable, time exceeded, redirect, router discovery, IPv6 neighbor discovery and any other type. Requests aimed at this Mac are on by default; a ping is *Accepted* when this Mac sends the echo reply and *No response* otherwise (firewall drop or stealth mode; macOS never answers timestamp or address-mask requests). The other kinds are informational and are recorded as they arrive. ICMP has no port, so it is never *Rejected*.

## Why a privileged helper (the security model)

macOS gives **no user-level API** that hands an app all inbound packets — and
none at all for ICMP. Seeing raw packets requires elevated privilege. Instead of
running the whole app as root (or opening `/dev/bpf` to an entire user group, as
Wireshark's *ChmodBPF* does), PortSentry isolates the privilege:

- A small daemon **`portsentryd`** runs as root (installed once via a
  `LaunchDaemon`). It is the **only** component that can capture; it opens
  `/dev/bpf`, parses packets, and emits **already-parsed event metadata** over a
  local Unix socket.
- The app connects to that socket as a normal user. The raw-capture capability
  **never leaves the daemon**.
- Two locks on the socket: it is `0600`, owned by the invoking user, **and** the
  daemon verifies the connecting process is the PortSentry app itself
  (`LOCAL_PEERPID` + executable path).

This means **only PortSentry sees the traffic** — not every other process
running under the same account.

## Architecture

- **Language / UI:** Swift 6, SwiftUI, Swift Concurrency (`async/await`, actors).
- **Capture:** raw **BPF** (`/dev/bpf`) via a thin C shim (`CBPF`) — no libpcap,
  no third-party dependencies.
- **The packet parser is pure and headless**, so link-layer / IPv4 / IPv6 /
  TCP / UDP / ICMP parsing is unit-tested with hand-crafted packets — no root
  needed to test it.

```
PORTSENTRY/
  PortSentryCore/            Swift package — no UI
    Sources/CBPF/            C shim over <net/bpf.h> ioctls + peer/process lookup
    Sources/PortSentryCore/  Model · PacketParser · BPFCaptureMonitor ·
                             NetworkInterface · ServiceNames · ReverseDNS ·
                             IPClassifier · IPMatcher · ProcessLookup ·
                             LocalSocketServer · HelperClient · HelperProtocol ·
                             MonitorService · MonitorConfiguration ·
                             EventStore (SQLite) · EventExporter
                             (parked: DetectionEngine · HoneypotMonitor ·
                             FirewallLogMonitor — see Status table above)
    Sources/portsentryd/     Privileged capture daemon (root)
    Sources/pscapture/       Headless diagnostic CLI
    Tests/                   Swift Testing: parser · IPC · detection · honeypot ·
                             enrichment · IP matcher
  App/Sources/               SwiftUI app: PortSentryApp · AppDelegate (Dock/menu-
                             bar/window lifecycle) · AppModel · ContentView ·
                             StatusBar · EventTable · SettingsView ·
                             NotificationSettings · AlertCenter (SignalCore
                             banners) · HelperInstaller · HelpView/HelpTopic ·
                             AboutView · Uninstaller
  Scripts/                   install-helper.sh · uninstall-helper.sh · uninstall.sh
  project.yml                XcodeGen spec (source of truth for the .xcodeproj)
  README / CHANGELOG / LICENSE
```

### Why not sandboxed

The app cannot use the App Sandbox (it talks to a system daemon over a Unix
socket and the daemon reads `/dev/bpf`). It is therefore distributed **outside
the Mac App Store**.

## Build & test

App (SwiftUI):

```bash
xcodegen generate          # brew install xcodegen  (only if project.yml was edited)
xcodebuild -project PortSentry.xcodeproj -scheme PortSentry -configuration Debug build
# or just open PortSentry.xcodeproj in Xcode and Run.
```

## Testing

Port Sentry has three layers of tests. The first two are automatic; the third needs a second
machine because a Mac never captures its own traffic.

| Layer | What it covers | How to run |
|---|---|---|
| **Core tests** (`PortSentryCore/Tests`, Swift Testing, 110+ tests) | Packet parser (TCP flags, scan probes, UDP request/reply heuristic, ICMP/ICMPv6, IPv4/IPv6), handshake and UDP/ICMP state tracker (accepted / rejected / no response), detection engine, IP classification and broadcast/multicast filters, ICMP kinds, configuration (including old saved settings), SQLite event store, exporter, IPC between daemon and app, capture-interface selection (candidates, default route, chosen list), notification rules and gate | `cd PortSentryCore && swift test` |
| **App tests** (`App/Tests`, target `PortSentryTests`) | The notification model: every notification maps back from its sample, has text and its own icon asset, profiles select the documented sets, outline colour per state, which fields each module can show and how saved field lists are merged | `xcodebuild -project PortSentry.xcodeproj -scheme PortSentry test` |
| **Live traffic** (`Scripts/live-traffic.sh` + `verify-live.sh`) | The whole chain with real packets: accepted and rejected TCP, NULL / FIN / XMAS scan probes, rejected UDP, ping, informational ICMP | see below |

Everything automatic in one go (quits and relaunches a running Port Sentry, because the app
tests use the app as host and only one instance may run):

```bash
Scripts/run-tests.sh                 # core + app tests
Scripts/run-tests.sh --release       # also a Release build, version = project.yml, CHANGELOG entry
Scripts/run-tests.sh --core-only     # headless, no Xcode needed
```

**Live traffic.** On the Mac running Port Sentry (helper installed, monitoring on) start a
listener, e.g. `nc -l 8000`. From **another Mac** on the same network (`brew install nmap`):

```bash
Scripts/live-traffic.sh <ip-of-the-Port-Sentry-Mac> [open-port] [closed-port] [closed-udp-port]
# prints "start-epoch: N" and runs scenarios T01–T16 with a pause between them
```

Back on the Port Sentry Mac:

```bash
Scripts/verify-live.sh <ip-of-the-other-Mac> <start-epoch> [open-port] [closed-port] [closed-udp-port]
# queries the event database and prints PASS / FAIL / SKIP for each scenario
```

### Traffic scenarios (TCP, UDP, ICMP)

Replace `<ip>` with the address of the Mac running Port Sentry. The same list is in the app, under Help > *Testing with traffic*.

| Scenario | How (from the other Mac) | Expected |
|---|---|---|
| TCP accepted | `On the Mac under test: nc -l 8000. From the other Mac: nc -z <ip> 8000` | Green check, green outline |
| TCP rejected | `nc -z <ip> 8999 (a port nobody listens on)` | Red cross, red outline |
| TCP no response | `Stealth mode on (System Settings > Network > Firewall > Options), then nc -z -w 3 <ip> 8999` | Gray dots, gray outline |
| Scan probe NULL / FIN / XMAS | `sudo nmap -sN (or -sF, -sX) -p 20-30 -Pn <ip>` | Orange exclamation, orange outline |
| Connect and SYN scans | `nmap -sT -p 1-1024 <ip> and sudo nmap -sS -p 1-1024 <ip>` | One row per port, accepted or rejected |
| UDP rejected | `echo hi \| nc -u -w 2 <ip> 9998 (closed port)` | Red cross on teal |
| UDP accepted | `On the Mac under test: nc -u -l 9000. From the other Mac: echo hi \| nc -u -w 2 <ip> 9000` | Green check on teal |
| UDP no response | `Stealth mode on, then echo hi \| nc -u -w 2 <ip> 9998` | Gray dots on teal |
| ICMP echo (ping) | `ping -c 2 <ip>` | Violet; answered, or no response with stealth mode |
| ICMP timestamp, information, address mask | `sudo nping --icmp --icmp-type 13 (or 15, 17) -c 1 <ip>` | Violet with a gray i badge (macOS does not answer) |
| ICMP unreachable, time exceeded, redirect, router | `sudo nping --icmp --icmp-type 3 (or 11, 5, 10) -c 1 <ip>` | Violet with a gray i badge |
| IPv6 echo and neighbor discovery | `ping6 <ipv6> and sudo nping -6 --icmp --icmp-type 128 <ipv6>` | Same icons, IPv6 addresses |

`live-traffic.sh` runs T01 to T16 (everything above except the stealth-mode and IPv6 variants, which need a system setting or an IPv6 address: run those by hand).

The port-scan and flood scenarios (T09, T10) report SKIP: the detection engine is not part
of the live pipeline yet (see `ROADMAP-2.0.txt`).

`pscapture` (`swift run pscapture`, or `sudo .build/debug/pscapture --all`) prints what the
capture sees, packet by packet, which helps when a live scenario does not show up.

## Install the capture helper (required, once)

Capturing raw packets needs root, isolated in a small daemon (`portsentryd`)
that only PortSentry can talk to. Install it **once**:

- **From the app (recommended):** press **Start** (or open **Settings ▸
  Capture**) and click **Install helper…**. macOS shows its native
  administrator-password dialog once; afterwards the app connects automatically,
  even after a reboot — no password again. The daemon binary is bundled in the
  app, so nothing else is needed.
- **From the terminal (alternative):** a transparent, reviewable script:

  ```bash
  sudo Scripts/install-helper.sh            # captures on every active interface
  sudo Scripts/install-helper.sh "" en0     # or pin a single interface
  ```

Then open PortSentry and press **Start**. To generate a test event, connect
**from another host** on the network: `nc <this-mac-ip> 22` (traffic from the
local machine is filtered out).

If the app was rebuilt with a newer daemon than the one currently installed, the
status bar and **Settings ▸ Capture** show **"Update helper…"** instead of
"Install…" — capture logic lives in the daemon, so a plain app rebuild alone
does not change its behavior until the daemon is redeployed.

Diagnostic without the GUI:

```bash
sudo PortSentryCore/.build/release/portsentryd   # or: sudo PortSentryCore/.build/debug/pscapture
```

## Dock / menu bar

Port Sentry can show its icon in the **Dock**, the **menu bar**, **both**, or
**neither** (Settings ▸ General ▸ Icon). In menu-bar-only or no-icon mode,
closing the window keeps it running in the background with no Dock icon;
reopen it from the menu-bar item (if any) or by launching the app again. Only
one window and one running instance are allowed at a time.

## Uninstall

- **From the app (recommended):** **Settings ▸ General ▸ Uninstall** (also
  **Uninstall…** in the menu-bar menu) offers three choices:
  - **App and Helper** — removes the helper, the local history, preferences and
    Privacy permissions, then moves the app to the Trash.
  - **App Only** — the same, but leaves the capture helper installed.
  - **Helper Only** — removes just the capture daemon; the app stays.
- **From the terminal:**

  ```bash
  sudo Scripts/uninstall.sh              # app + helper + all traces
  sudo Scripts/uninstall-helper.sh       # just the helper (daemon, plist, socket)
  ```

The `/dev/bpf*` devices return to `root:wheel 0600` on the next boot.

## Roadmap

- **Basic phase (done):** inbound TCP attempts to any port, live table,
  local SQLite history, connection enrichment (service, reverse DNS, IP
  category, owning process), configurable/reorderable notification fields,
  CSV/JSON export, privileged helper with in-app install/update/uninstall,
  Dock/menu-bar/no-icon modes, app icon.
- **Next:** detection engine (port scan / flood),
  firewall-block events. The traffic the capture does not see yet is listed in `ROADMAP-2.0.txt`.
- **Later:** statistics & charts, whitelists/blacklists, whois, threat intel,
  rich non-native notifications.
- **Advanced:** Network Extension backend for zero-privilege capture and precise
  request-vs-reply classification.

## Privacy

PortSentry reads packet metadata on the local machine and stores it in a local
SQLite database. There is no telemetry and nothing is sent to any Anthropic- or
vendor-style external service. One caveat: **reverse-DNS lookups** on inbound
source IPs (the "Host" field) go through the system's configured DNS resolver,
same as any hostname lookup — this can reach a DNS server outside the machine,
including over the internet for public IPs.

## Manual test plan

[`TESTING.txt`](TESTING.txt) lists the hands-on checks (inbound TCP / UDP / ICMP
detection, things that must *not* be reported, notifications and icons, interfaces,
filters, export, helper lifecycle and security spot checks), plus the numbering of the
automated and live scenarios described under *Testing* above.

## Third-party

- [SignalCore](https://github.com/jensyleo/SignalCore) — notification delivery
  (banners, themes, quiet hours), GPL-3.0, used as a Swift package.
- No other third-party code. No libpcap, no Wireshark code; the older,
  unrelated Linux tool also called "PortSentry" shares no code with this
  project and is not affiliated with it.

## License

[GNU GPL v3.0](LICENSE) © 2026 Jensy Leonardo Martínez Cruz.

PortSentry is free software: you can redistribute it and/or modify it under the
terms of the **GNU General Public License, version 3**. It is distributed in the
hope that it will be useful, but **WITHOUT ANY WARRANTY**. See the [LICENSE](LICENSE)
file for the full terms.
