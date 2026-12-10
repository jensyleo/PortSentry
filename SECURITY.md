# Security Policy

## Supported versions

Only the latest release receives security fixes. Please update before reporting.

## Reporting a vulnerability

Please report vulnerabilities privately rather than in a public issue, using
**Report a vulnerability** in this repository's **Security** tab (GitHub private
vulnerability reporting). Include a description, steps to reproduce, the
potential impact, and a suggested fix if you have one.

## Security model

Port Sentry cannot run in the App Sandbox and is distributed outside the Mac App
Store as an ad-hoc signed, **non-notarized** app. Things worth knowing:

- **The app never runs as root.** Raw capture is isolated in a small daemon,
  `portsentryd`, installed once as a LaunchDaemon. It is the only component that
  opens `/dev/bpf`, and it only emits already-parsed event metadata — never raw
  packets.
- **The daemon's socket has two locks:** `/var/run/portsentry.sock` is mode
  `0600`, owned by the installing user, **and** the daemon verifies that the
  connecting process is the Port Sentry app (`LOCAL_PEERPID` + executable path).
  This is not a hard boundary against code running as the same user; it keeps
  casual same-account processes from reading the traffic.
- **Capture is receive-only.** The BPF device is set not to see outbound packets,
  and Phase 1 reports only inbound TCP SYNs.
- **Installing the helper** asks for the administrator password through macOS's
  own dialog (`osascript … with administrator privileges`); Port Sentry never
  sees or stores the password.
- **Reverse DNS** of source addresses goes through the system resolver and can
  reach a DNS server outside the machine. Otherwise nothing is sent anywhere;
  there is no telemetry.
- Downloads: only use the `.dmg`/`.zip` from this repository's GitHub Releases.
  Because the app is not notarized, macOS shows a Gatekeeper warning on first
  launch.

## Security fixes

### Unreleased

#### CWE-1236 — CSV formula injection
Hostnames (reverse-DNS) and process names are attacker-influenceable, and the CSV
export is meant to be opened in Excel or Numbers. A value starting with `=`, `+`,
`-`, `@`, tab or carriage return would be evaluated as a formula. Such values are
now prefixed with `'` (`EventExporter.escapeCSV`, covered by unit tests).

## Dependencies

The privileged daemon and the capture/parsing engine use only Apple frameworks
and the Swift standard library. The app additionally uses
[SignalCore](https://github.com/jensyleo/SignalCore) (notification banners).
