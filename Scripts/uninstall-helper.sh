#!/bin/bash
#
# Uninstaller for the Port Sentry privileged helper.
# Reverts everything install-helper.sh did.
#
# Usage:  sudo ./uninstall-helper.sh

set -euo pipefail

LABEL="com.jensyleo.portsentry.helper"
SUPPORT_DIR="/Library/Application Support/PortSentry"
PLIST="/Library/LaunchDaemons/$LABEL.plist"
SOCKET="/var/run/portsentry.sock"

if [[ $EUID -ne 0 ]]; then
    echo "This script must be run with sudo." >&2
    exit 1
fi

echo "Unloading daemon…"
launchctl bootout system "$PLIST" 2>/dev/null || true

echo "Removing files…"
rm -f "$PLIST"
rm -f "$SUPPORT_DIR/portsentryd"
rmdir "$SUPPORT_DIR" 2>/dev/null || true
rm -f "$SOCKET"
rm -f "/var/log/portsentryd.log"

echo "Helper uninstalled. The /dev/bpf* devices return to root:wheel 0600 at next boot."
