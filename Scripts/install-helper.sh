#!/bin/bash
#
# Installer for the Port Sentry privileged helper (portsentryd).
#
# What it does (reviewable line by line):
#   1. Copies the portsentryd binary to /Library/Application Support/PortSentry/
#   2. Writes a LaunchDaemon in /Library/LaunchDaemons/ that runs it as root at
#      boot, passing it YOUR user's UID (so only you can connect to the socket).
#   3. Loads the daemon.
#
# The daemon ONLY emits already-parsed events over a local socket; the ability
# to capture traffic never leaves it. Reversible with uninstall-helper.sh.
#
# Usage:  sudo ./install-helper.sh [path-to-portsentryd-binary] [interface]
#         (with no binary, it is built with 'swift build -c release')
#         (interface optional, e.g. en0; default uses the default route)

set -euo pipefail

LABEL="com.jensyleo.portsentry.helper"
SUPPORT_DIR="/Library/Application Support/PortSentry"
DAEMON_DEST="$SUPPORT_DIR/portsentryd"
PLIST="/Library/LaunchDaemons/$LABEL.plist"
SOCKET="/var/run/portsentry.sock"

if [[ $EUID -ne 0 ]]; then
    echo "This script must be run with sudo." >&2
    exit 1
fi

# UID of the real user who invoked sudo.
TARGET_UID="${SUDO_UID:-$(id -u)}"
INTERFACE="${2:-}"

# Locate / build the binary.
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CORE_DIR="$(cd "$SCRIPT_DIR/../PortSentryCore" && pwd)"
DAEMON_SRC="${1:-}"

if [[ -z "$DAEMON_SRC" ]]; then
    echo "Building portsentryd (release)…"
    ( cd "$CORE_DIR" && sudo -u "#$TARGET_UID" swift build -c release --product portsentryd )
    DAEMON_SRC="$CORE_DIR/.build/release/portsentryd"
fi

if [[ ! -f "$DAEMON_SRC" ]]; then
    echo "portsentryd binary not found at: $DAEMON_SRC" >&2
    exit 1
fi

echo "Installing helper…"
mkdir -p "$SUPPORT_DIR"
cp "$DAEMON_SRC" "$DAEMON_DEST"
chown root:wheel "$DAEMON_DEST"
chmod 755 "$DAEMON_DEST"

# Daemon arguments.
ARGS="        <string>$DAEMON_DEST</string>
        <string>--uid</string>
        <string>$TARGET_UID</string>"
if [[ -n "$INTERFACE" ]]; then
    ARGS="$ARGS
        <string>--interface</string>
        <string>$INTERFACE</string>"
fi

cat > "$PLIST" <<PLIST_EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>$LABEL</string>
    <key>ProgramArguments</key>
    <array>
$ARGS
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardErrorPath</key>
    <string>/var/log/portsentryd.log</string>
</dict>
</plist>
PLIST_EOF

chown root:wheel "$PLIST"
chmod 644 "$PLIST"

# (Re)load the daemon.
launchctl bootout system "$PLIST" 2>/dev/null || true
launchctl bootstrap system "$PLIST"
launchctl enable "system/$LABEL" 2>/dev/null || true

echo "Helper installed and loaded."
echo "  Binary:  $DAEMON_DEST"
echo "  Plist:   $PLIST"
echo "  Socket:  $SOCKET (owner uid=$TARGET_UID)"
echo "  Log:     /var/log/portsentryd.log"
echo
echo "Open Port Sentry and press Start. To uninstall: sudo ./uninstall-helper.sh"
