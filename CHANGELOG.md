# Changelog

All notable changes to **PortSentry**. Format based on
[Keep a Changelog](https://keepachangelog.com/); this project follows
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- A complete test suite, documented in the README (*Testing*): 110 core tests (classification, ICMP kinds, configuration, event store and interface selection on top of the parser, tracker, detection and IPC ones), 8 app tests for the notification model (icons, profiles, outline colours, fields), `Scripts/run-tests.sh`, and live-traffic scenarios run from a second Mac (`Scripts/live-traffic.sh`, `Scripts/verify-live.sh`).

- Help > *Testing with traffic* and a README table listing every TCP, UDP and ICMP scenario (accepted, rejected, no response, scan probes, every ICMP type) with the command to send it and the icon to expect; `live-traffic.sh` and `verify-live.sh` now cover ICMP timestamp, information, address mask, time exceeded, redirect and router discovery (T11 to T16).

### Fixed
- The app's menus did not open after the window was shown from the background: macOS ignored the activation requested in the same turn as the switch out of background mode, so the menu bar belonged to an inactive app. The app now keeps asking until it is active.

## [1.4.0] - 2026-12-21

### Added
- Settings ▸ Notifications: a Profiles picker (Minimal, Recommended, All, Custom); a fourth module, Detections, with Port Scan, Connection Flood and Blocked by the Firewall as notifications of their own; the notification fields are chosen per module (ports, service and process are not offered for ICMP, TCP flags only for TCP); the module's own icon can be changed; the ICMP module lists the types that can notify (the same list as Settings ▸ Capture); the pencil in Settings ▸ Preview jumps to that notification's icon and highlights it; the Settings window can be resized.
- Help and README: a complete description of every state (Accepted, Rejected, No response, Attempt, Scan probe, Port Scan, Flood, Blocked), how each is decided and which notification it raises.

### Changed
- Settings ▸ Notifications is rebuilt as a list of modules (TCP, UDP, ICMP) beside the selected module's settings, with Notifications and Icons tabs: a switch per module, a checkbox per notification (accepted, rejected, no response, scan probe, ping answered / unanswered, ICMP message), a simulator, the fields shown, and an icon (symbol, own picture or default) for each notification. Settings ▸ Preview is organised the same way, and the banner appearance (sound, corner, time on screen per module) can now be set per protocol. Earlier per-notice icon choices are reset; the old scan-probe and connection switches carry over.

### Added
- Banners now carry their severity, so Settings ▸ Appearance ▸ Banner styles applies to them. First run defaults: warnings get an orange outline; critical alerts a red outline and stay until closed. Existing appearance choices are left alone.
- Clicking a banner brings the window forward with that event selected and the details sidebar open.
- Settings ▸ History: the banners that were shown, newest first, kept for 1–90 days (7 by default), with a switch and Clear History.
- Capture on every active interface: Wi-Fi, Ethernet, USB or Thunderbolt adapters and VPN tunnels are captured at once, and follow the interfaces as they come and go (adapter plugged in, VPN up, cable pulled). Settings ▸ General ▸ Network interfaces chooses between the default route only (read from the system, as macOS reports the primary interface), every detected interface (default), or only the ones you tick; the detected interfaces are listed there with their state, and the default route is marked. The capture reacts to link and route changes at once, not only on a timer. Interfaces with no address or only a link-local one are left out. The helper must be updated once (Settings ▸ Capture ▸ Update).
- Settings: Appearance sits next to General. VPN tunnels are labelled as such in the interface name.
- Notifications can show the interface the traffic arrived on (new "Interface" field in Settings ▸ Notifications, on by default). The details sidebar is now closed by default; the toolbar button opens it.
- Banner outline by state: accepted green, rejected red, no response and informational gray, warnings orange (critical alerts keep the red one and stay until closed). The colours are the severity styles of Settings ▸ Appearance ▸ Banner styles (accepted = Connected, rejected = Gone, no response = Information), where each can be changed or switched off; set once, existing choices are kept.
- Port Sentry no longer plays any sound: banners are silent by default, sounds chosen earlier are cleared once (Settings ▸ Appearance can still pick one), the system-notification Sound switch is gone and a failed export no longer beeps.
- The ICMP notification icon shows a sonar ping (a source sending pulses) instead of the traffic light, which read as a list.
- Notification icons: the background is always the protocol (TCP blue, UDP teal, ICMP violet) and the badge in the corner is the state — green check, red cross, gray dots (no response), orange exclamation mark (scan probe), gray "i" (informational ICMP). No response and scan probe no longer look like Rejected, and Port Scan, Connection Flood and Blocked by the Firewall have orange shield icons of their own with a red exclamation badge. The badge is drawn about one and a half times as large, so the state is what you notice first.
- Informational ICMP (destination unreachable, time exceeded, redirect, router and neighbor discovery) gets a neutral gray icon with an "i" badge in notifications and in the details sidebar, instead of the red "rejected" one.
- Double-click the divider at the right edge of a column header to size that column to its widest content. Columns can now also be narrowed freely.

## [1.3.0] - 2026-12-21

### Added
- Sortable columns and a row context menu (copy rows, copy source IP / destination port, ignore source IP); multiple rows can be selected.
- Details sidebar: selecting a row shows its full details in an inspector on the right (connection, remote source, destination, local process, TCP flags / ICMP type, detail), with a Copy details button. The toolbar's Inspector button shows or hides it.
- Event table colors: rows are tinted by protocol (TCP blue, UDP teal, ICMP violet) and warnings / critical rows keep orange / red; the State dot is green (Accepted), red (Rejected) or gray (No response). A toolbar Color legend button explains the colors.

### Changed
- The in-app Help is brought up to date: new topics Reading the table, Accepted / Rejected / No response and Choosing what is recorded, and the stale TCP-only and receive-only statements are gone.

## [1.2.0] - 2026-12-17

### Added
- ICMP: inbound messages are reported with their own icons. Settings > Capture > "ICMP types to record" chooses which kinds: echo request (ping), echo reply, timestamp, information and address-mask requests, destination unreachable, time exceeded, redirect, router discovery, IPv6 neighbor discovery, and any other type. Requests aimed at this Mac are on by default and get a state — Accepted when this Mac answers (echo reply), No response otherwise; the other kinds are informational and recorded as they arrive. Needs the helper reinstalled.
- Settings > Capture > "Ignore broadcast and multicast traffic": TCP, UDP and ICMP each get a Broadcast and a Multicast checkbox (all on by default). Broadcast is 255.255.255.255 or the subnet's address (e.g. 192.168.1.255); multicast is 224.0.0.0/4 and ff00::/8 — device-discovery chatter (mDNS, SSDP, NetBIOS). Rows already saved stay.
- "ICMP type" column in the event table, number first (e.g. "8 · ICMP echo request (ping)", "4 · ICMP type 4"), and the type numbers beside each kind in Settings, and Record all types / Defaults buttons in the ICMP types list.
- Interface column: the network interface a packet arrived on, shown as `en0 (Wi-Fi)`. It is also stored and exported (CSV `interface`). Needs the helper reinstalled; older rows show a dash.
- The event table's columns can be shown, hidden and reordered (header right-click, the toolbar Columns menu, or dragging headers) and the choice is remembered; Reset Columns restores the default.
- UDP: inbound datagrams are now reported, with their own Accepted / Rejected icons. State comes from how this Mac answers: a reply or a bound port (Accepted), an ICMP port-unreachable (Rejected), otherwise No response. Replies to this Mac's own UDP traffic (DNS, QUIC, NTP…) are recognised through a flow table and not reported;  further datagrams of the same stream within 30 s add no rows. Needs the helper reinstalled (Settings > Helper).

## [1.1.0] - 2026-12-16

### Fixed
- The helper no longer dies with SIGPIPE when a client disconnects while it is writing (it was restarted by launchd each time the app was relaunched or lost its connection). SIGPIPE is ignored and client sockets use SO_NOSIGPIPE.

### Changed
- Accepted vs rejected is now read from the real handshake: the helper also captures the packets this Mac sends, pairing each inbound SYN with its SYN+ACK (Accepted), RST (Rejected) or silence after 1.5 s (No response, e.g. firewall drop or stealth mode). This replaces the "is a process listening?" guess, which missed ports that were re-opening or blocked by the firewall. Retransmitted SYNs collapse into one row. Needs the helper reinstalled (Settings > Helper).

### Added
- TCP notices now use dedicated icons: accepted (something was listening on the port) or rejected (closed port), shown in banners, the Preview tab and the Notifications tab. UDP/ICMP icons and per-interface badges are drawn but not wired yet.


### Added — 2026-12-11 · TCP flags, scan-probe detection and Notifications/Preview tabs
- **TCP flags** are captured and shown (SYN, ACK, RST…): new *Flags* column,
  a "TCP flags" notification field, and a `tcp_flags` column in the database
  and CSV export. Source IP and source port are merged into one *Source* column.
- **Scan probes** are detected and reported as warnings: NULL, XMAS
  (FIN+PSH+URG), FIN without ACK, SYN+FIN and SYN+RST. `pscapture --all`
  prints every TCP packet for diagnostics.
- **Settings ▸ Notifications**: per-notice on/off (inbound connection, scan
  probe), custom icon per notice (suggestions, SF Symbol by name, restore
  defaults) and the details-shown list (moved from Alerts).
- **Settings ▸ Preview**: buttons that show real banners (normal, closed
  port, repeats, burst, NULL / FIN / XMAS / SYN+FIN probes) without recording
  anything or touching the notification rules.
- **Settings ▸ Appearance** previews use Port Sentry notices.
- Menu-bar item uses the app icon. ⌘W hides the window; the Dock icon is
  dropped only in menu-bar-only / no-icon modes.
- **Silent launch**: no window at start, only the configured icon(s); the
  window opens when the app is launched again or an icon is used. Monitoring
  resumes by itself unless it was stopped manually.
- The helper connection is watched and re-established automatically. Fixed along the way: when
  the helper restarted (for example after a network change) the app kept saying "Monitor active"
  but received nothing until it was relaunched; the event stream now ends when the helper
  connection is lost, so the app reconnects on its own.
- Events that arrive in the same second are listed by destination port, so a port scan reads
  20, 21, 22… instead of the scanner's random probing order (newest second still on top;
  exports keep arrival order).
- **Done button and Esc** in Settings and About (Help already had them): Return or
  Done closes the window, Esc does the same.
- Six protocol notice icons (TCP / UDP / ICMP, accepted / rejected) as
  placeholder artwork, not wired to notices yet.

### Changed — 2026-12-10 · Test plan matches the current app
- `TESTING.txt`: the uninstall test (I3) now covers the three options (App and
  Helper, App Only, Helper Only), and the port-scan test (B4) points to the
  notification repeat cooldown and burst guard.

## [1.0.0] — 2026-12-10

### Added — 2026-12-10 · Notification model (rules, repeat cooldown, burst guard)
- New `NotificationGate` in the Core with three layers: **rules** (any source /
  outside the local network / local network only; only-ports and never-ports),
  a **repeat cooldown** per source + port + protocol (default **3 s**: SYN
  retransmits and retries are recorded but not notified) and a **burst guard**
  (default 5 notifications per 10 s, so a port scan cannot flood the screen).
  The next notification says how many repeats / other attempts were held back.
  Configure it in **Settings ▸ Alerts ▸ Rules**. Every connection is always
  recorded. Previously a fixed 60 s cooldown silently hid repeated attempts.

### Fixed — 2026-12-10 · Ports shown without thousands separators
- Source/destination ports were localized (`51.658`); they now show as plain
  numbers (`51658`).

### Added — 2026-12-10 · Uninstall the app, the helper, or both
- Settings ▸ General ▸ Uninstall now has **App and Helper**, **App Only** and
  **Helper Only**; the menu-bar **Uninstall…** item asks which one.

### Security — 2026-12-02 · CSV formula injection (CWE-1236)
- CSV export now prefixes values starting with `=`, `+`, `-`, `@`, tab or CR with
  `'`, since reverse-DNS hostnames and process names are attacker-influenceable.
  Added `SECURITY.md` and unit tests.

### Added — 2026-12-02 · SignalCore banners, About window, richer menus
- Alerts can now be shown as **self-drawn banners** (SignalCore): choose corner,
  display, size, material, lifetime, sound, themes and quiet hours in
  **Settings ▸ Appearance**. Settings ▸ Alerts has a **Style** picker (banner or
  macOS notification; banner is the default) and **Send a Test Notification**.
- New **About Port Sentry** window; the menu-bar menu gained About, Help and
  **Send a Test Notification**.

### Changed — 2026-09-07 · Searchable Help window (replaces the plain alert)
- Help ▸ Port Sentry Help is now a searchable sidebar of topics (What Port
  Sentry does, Getting started, Reading source & destination, Alerts &
  notifications, Icon & window, Uninstall, Privacy, License), matching the
  Help window used across the app's siblings, instead of a single scrolling
  `NSAlert`. New `HelpView`/`HelpTopic`.

### Fixed — 2026-07-07 · Status shows "active" only when actually capturing
- The status bar no longer shows a green "Monitor active" while the helper is
  not installed (it was contradictory with the "Capture helper not installed"
  prompt). "Active" now requires the monitor to be running **and** the helper
  installed. (Found via visual inspection of the window.)

### Changed — 2026-07-07 · Phase 1 is TCP-only (UDP & ICMP deferred)
- The parser now reports **TCP only** by default (`PacketParser.reportedProtocols
  = [6]`). TCP gives reliable inbound-initiated detection (SYN without ACK); UDP
  and ICMP need connection-state tracking to separate genuine inbound from
  replies, so they are parked for a later phase. The UDP/ICMP parsing is kept and
  still unit-tested via `PacketParser(reportedProtocols: .allProtocols)`.

### Added — 2026-07-07 · Detect and update an outdated helper
- The app now detects when the installed daemon differs from the one bundled in
  the current build (`HelperInstaller.isOutdated`) and offers **Update helper…**
  (status bar and Settings ▸ Capture). This matters because the packet parsing /
  filtering runs in the daemon, so rebuilding the app alone doesn't change
  behavior until the daemon is redeployed. Updating reinstalls the daemon and
  reconnects.

### Changed — 2026-07-07 · Report only genuinely-inbound traffic (drop replies)
- Replies to this Mac's own outbound traffic are no longer reported (only truly
  inbound-initiated traffic). Heuristic, without connection-state tracking:
  a UDP reply is dropped when the well-known service is on the **source** side
  (e.g. a DNS reply `:53 → :20105`, or QUIC `:443 → :51948`) or the destination
  is a local ephemeral port (≥ 49152); a genuine inbound request targets a
  service port on this machine. ICMP reply/error types (echo reply, destination
  unreachable, time exceeded, …) are dropped while inbound-initiated types are
  kept; TCP already reported inbound SYNs only. Full request-vs-reply
  classification is a later phase.

### Documented — 2026-07-07 · Source/destination semantics for inbound traffic
- Clarified (in the app's Help, the README "Reading source & destination", and
  `PacketParser`) that source/destination are relative to traffic direction:
  for inbound traffic the source is the external host (remote/ephemeral port)
  and the destination port is the port targeted on this Mac — which drives the
  service name. Verified the code already follows this. Documented the caveat
  that inbound UDP also includes replies to our own outbound traffic (service on
  the source side, high destination port); distinguishing those is a future task.

### Changed — 2026-07-07 · Notification title/subtitle + hide empty fields
- Title is now just **"Inbound TCP / UDP / ICMP"**; the subtitle shows the
  **destination service and port** ("SSH (22)", else "Port 22"; for ICMP the
  type). The body leads with the **source IP**.
- **Empty fields are no longer shown at all** (no "—"): Service, Process, Origin
  and Host are omitted when there's no data.
- Default field order/enablement updated to match (source first; Service,
  Destination, Protocol, Direction off by default since they're in the
  title/subtitle). Use "Reset fields to defaults" to adopt the new layout.
- Settings: the "Ignored IPs" help text moved to the section **footer** (macOS
  style); the field spans the full width with the example as a placeholder.

### Added — 2026-07-07 · Configurable notification content
- **Settings ▸ Alerts** now lets you choose **which fields** appear in
  notifications (per-field toggles) and **reorder** them (drag). Fields: Time,
  Direction, Protocol, Source, Destination, Host, Origin, Service, Process,
  State, Action. Persisted; "Reset fields to defaults" included.
- Reduced duplicated content: the body is one line per enabled field; Protocol
  and Direction are **off by default** (already in the title); **Host is hidden
  when it equals the source IP** (no real reverse-DNS name); ICMP / port-less
  rows omit the `:port`.

### Added — 2026-07-07 · Wildcards and ranges in Ignored IPs
- The "Ignored IPs" filter now supports **wildcards** (`192.168.1.*`, `10.0.*`)
  and **ranges** (`192.168.1.10-192.168.1.50` or the last-octet shorthand
  `192.168.1.10-50`), in addition to exact IPs. New `IPMatcher` in the Core with
  unit tests.

### Changed — 2026-07-07 · Notifications auto-dismiss; live helper-status in the UI
- Each notification is **auto-removed after 5 seconds** if not interacted with
  (via `removeDeliveredNotifications`), so they don't pile up in Notification
  Center.
- `helperInstalled` is now observed app state (refreshed on window appear and
  after install/uninstall), so the status bar reflects an uninstalled helper
  **immediately** — previously the "Capture helper not installed" prompt only
  appeared after pressing Start.

### Fixed — 2026-07-07 · Helper-loss detection + orphan log cleanup
- When the helper connection drops (daemon stopped or helper uninstalled) while
  monitoring, the app now detects the ended event stream, sets the monitor to
  stopped, and the status bar shows "Capture helper not installed" with the
  Install button — instead of staying on a stale "Monitor active".
- The uninstallers (in-app and scripts) now also remove `/var/log/portsentryd.log`,
  the only orphan the previous uninstall left behind.

### Fixed — 2026-07-07 · Settings from the menu-bar item
- "Settings…" in the menu-bar menu now opens Settings even when the app has no
  key window (background/menu-bar mode), via SwiftUI's `openSettings` bridged to
  the AppDelegate. Previously only the ⌘, keyboard shortcut worked.

### Added — 2026-07-07 · "No icon" visibility option
- Icon options now include **No icon**: no Dock icon and no
  menu-bar item. Choosing it shows a note that the window is reopened by
  launching the app again (Launchpad / Spotlight / Finder). Re-launching a
  running instance reveals its window via a distributed notification, so it
  works even with no visible icon.

### Fixed — 2026-07-07 · Single window + reliable background retreat on close
- Switched the main scene from `WindowGroup` to a single `Window`, so the app
  never opens more than one window.
- Close handling no longer relies on an `NSWindowDelegate` (SwiftUI owns it):
  the app observes `NSWindow.willCloseNotification` and, in menu-bar mode,
  switches to `.accessory` and hides — dropping the Dock icon **and the app's
  menu bar** (the "Port Sentry" menu in the top-left). The single window is
  reopened via SwiftUI's `openWindow`, bridged to the AppDelegate.

### Fixed — 2026-07-07 · Reconnect to a just-installed helper
- The helper client now **retries the socket connection** briefly (≈2.4 s)
  instead of failing on the first attempt. This fixes the "capture helper is not
  running" message that could appear right after installing the daemon, before
  it had finished creating its socket.

### Changed — 2026-07-07 · UX fixes (helper prompt, background mode, Help, single instance)
- When the helper is not installed the status bar now shows a neutral "Capture
  helper not installed" with the **Install helper…** button, instead of a
  terminal-oriented error. The raw "not running" message only shows if the
  helper is installed but unreachable.
- Default icon mode is now **menu bar**. Closing the window fully
  retreats to the background (`.accessory` + `NSApp.hide`), so the app's menu bar
  disappears and only the status item remains; re-launching or the status item
  shows it again.
- Added a **Help ▸ Port Sentry Help** entry (was empty).
- Enforced a **single instance**: launching a second copy focuses the existing
  one and exits.

### Added — 2026-07-07 · Menu-bar app, icon options, full uninstaller
- Port Sentry is now an agent app (`LSUIElement`) that can show its icon in the
  **Dock**, the **menu bar**, or **both** (Settings ▸ General ▸ Icon). An
  `AppDelegate` switches the activation policy at runtime and manages an
  `NSStatusItem` menu (Show, Start/Stop, Install/Uninstall helper, Settings,
  Uninstall, Quit).
- Closing the window **hides** it and keeps the app running in the background;
  in menu-bar mode the Dock icon disappears. Re-launching the app (or the
  menu-bar item) shows it again.
- **Full in-app uninstaller** (`Settings ▸ General ▸ Uninstall Port Sentry…` and
  the menu-bar menu): removes the helper (admin prompt), local SQLite history,
  preferences, caches and TCC grants, then trashes the app. Added
  `Scripts/uninstall.sh` for the no-app-anymore case.

### Added — 2026-07-07 · In-app helper installer
- The privileged daemon can now be installed **from the GUI**: an **Install
  helper…** button (in the status bar when capture is unavailable, and in
  **Settings ▸ Capture**) triggers macOS's native administrator-password dialog
  via `osascript … with administrator privileges` — no Terminal, no paid account.
- The `portsentryd` binary is now **embedded in the app bundle** (release build,
  via a post-build step), so the installer deploys it without needing the source
  tree. Settings shows install status and offers **Uninstall…**.

### Added — 2026-07-07 · Connection enrichment + rich notifications
- Each inbound connection is now enriched with: **service name** for the port
  (`ServiceNames`, common set, expandable to full IANA), **reverse-DNS hostname**
  (`ReverseDNS`, async with a TTL cache, bounded so the pipeline never stalls),
  **source-IP category** (`IPClassifier`: Loopback/LAN/Link-local/Multicast/Public),
  and the **owning process, PID and user** (`ProcessLookup` via `libproc`, run in
  the root daemon since it must inspect processes of other users).
- **Notifications now carry all 14 fields** (time, direction, protocol, source
  IP/port, destination IP/port, service, host, process, PID, user, state, action).
  Action is `Logged` for now — allow/block requires a firewall backend (Network
  Extension), a future phase.
- `IncomingEvent` extended with `direction`, `service`, `hostname`, `processName`,
  `pid`, `user`, `ipCategory`, `decision`; SQLite schema and CSV export updated
  accordingly; event table gained Service / Host / Process columns.
- Evaluated Network Extension vs BPF: NE would add real allow/block + edge-case
  process attribution but requires a paid Apple Developer entitlement (or
  disabling SIP+AMFI for a non-distributable local build). Kept BPF for this
  phase; the capture source stays abstracted so an NE backend can drop in later.

### Added — 2026-07-04 · Privileged capture helper (XPC-style, security-first)
- New root daemon **`portsentryd`** (installed as a `LaunchDaemon`) is now the
  only component that touches `/dev/bpf`. It captures inbound packets and streams
  **already-parsed event metadata** as newline-delimited JSON over a local Unix
  socket (`/var/run/portsentry.sock`). The raw-capture capability never leaves
  the daemon.
- Socket is locked down two ways: `0600` owned by the installing user, **and**
  the daemon verifies the connecting peer is the PortSentry app
  (`LOCAL_PEERPID` + `proc_pidpath` suffix check via the `CBPF` shim).
- App side: new `HelperClient` connects to the socket and yields events; the app
  no longer needs root and never runs privileged. `MonitorService` now sources
  from the helper instead of in-process BPF.
- Transparent, reviewable install/uninstall scripts: `Scripts/install-helper.sh`
  (compiles the daemon, installs the plist with the user's UID, loads it) and
  `Scripts/uninstall-helper.sh`. Chosen over Wireshark-style *ChmodBPF* (which
  would expose BPF to a whole group) and over `SMAppService` (which requires a
  paid Developer ID) — this variant works with ad-hoc signing.
- `HelperProtocol`, `LocalSocketServer`, `HelperClient` added to the Core; IPC
  round-trip covered by a unit test (no root required).

### Added — 2026-07-04 · ICMP + grouped notifications
- Packet parser now recognizes **ICMPv4 (proto 1) and ICMPv6 (proto 58)**,
  reporting them with a human-readable type name (echo request, destination
  unreachable, etc.). ICMP has no ports, so those fields are 0.
- System notifications are **grouped and rate-limited** by source+port+protocol
  with a 60-second cooldown — no notification storms from mDNS/broadcast bursts;
  everything is still recorded in the table and SQLite.

### Changed — 2026-07-03 · Pivot from honeypot to raw BPF capture
- Reworked the capture strategy to report inbound TCP/UDP attempts toward **any
  port** (the original honeypot approach could only see ports the app itself
  opened). Introduced the `CBPF` C shim over `<net/bpf.h>` ioctls
  (`BIOCSETIF`, `BIOCIMMEDIATE`, `BIOCSSEESENT=0` for inbound-only, `BIOCGDLT`),
  a pure `PacketParser` (Ethernet / NULL / RAW → IPv4 / IPv6 → TCP-SYN / UDP),
  `BPFCaptureMonitor`, and `NetworkInterface` (default-route detection, local IPs).
- The live table now shows all 7 core fields: time, source IP, source port,
  destination IP, destination port, protocol, state.
- Port scan / flood detection, firewall-block events and the honeypot were
  **parked** for a later phase (code retained, not in the active pipeline).

### Added — 2026-07-03 · Initial scaffold (MVP engine + SwiftUI app)
- Created the `PortSentryCore` Swift package and the SwiftUI app following the
  project conventions (XcodeGen, Swift 6, non-sandboxed, `com.jensyleo` prefix).
- Domain model (`IncomingEvent`), configuration, `DetectionEngine` (sliding
  windows per IP for port scan / flood), SQLite `EventStore`, CSV/JSON exporter,
  live events table, status bar, settings, system notifications.
