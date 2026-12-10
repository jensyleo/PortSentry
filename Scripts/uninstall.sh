#!/bin/bash
#
# uninstall.sh — remove Port Sentry and every trace it leaves on this Mac.
# Port Sentry — Copyright (C) 2026 Jensy Leonardo Martínez Cruz — GNU GPL v3.0
#
# Use this if you no longer have the app (the app also has a built-in
# "Uninstall Port Sentry…" option in Settings ▸ General and in the menu-bar menu).
#
# Note: removing the privileged helper (daemon) needs root. Run this with sudo to
# remove everything in one go, or run 'sudo Scripts/uninstall-helper.sh' separately.

set -u
APP="PortSentry.app"
BUNDLE_ID="com.jensyleo.portsentry"

echo "Uninstalling Port Sentry…"

# 1. Quit if running.
osascript -e 'quit app "PortSentry"' 2>/dev/null || true
pkill -x PortSentry 2>/dev/null || true
sleep 1

# 2. Remove the privileged helper (needs root).
if [[ $EUID -eq 0 ]]; then
    LABEL="com.jensyleo.portsentry.helper"
    launchctl bootout system "/Library/LaunchDaemons/$LABEL.plist" 2>/dev/null || true
    rm -f "/Library/LaunchDaemons/$LABEL.plist"
    rm -rf "/Library/Application Support/PortSentry"
    rm -f "/var/run/portsentry.sock"
    rm -f "/var/log/portsentryd.log"
    echo "  Helper removed."
else
    echo "  Skipping helper removal (needs sudo). Run: sudo Scripts/uninstall-helper.sh"
fi

# 3. Remove the app bundle from the usual locations.
rm -rf "$HOME/Applications/$APP" "/Applications/$APP"

# 4. Preferences, saved state, caches, local data and TCC grants.
defaults delete "$BUNDLE_ID" 2>/dev/null || true
rm -f  "$HOME/Library/Preferences/$BUNDLE_ID.plist"
rm -rf "$HOME/Library/Saved Application State/$BUNDLE_ID.savedState"
rm -rf "$HOME/Library/Caches/$BUNDLE_ID"
rm -rf "$HOME/Library/HTTPStorages/$BUNDLE_ID"
rm -rf "$HOME/Library/Application Support/PortSentry"
tccutil reset All "$BUNDLE_ID" 2>/dev/null || true

echo "Done. Port Sentry and its traces have been removed."
