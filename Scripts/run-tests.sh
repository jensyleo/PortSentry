#!/bin/bash
# Runs every automated test of Port Sentry.
#   1. PortSentryCore (Swift Testing): parser, trackers, detection, IPC, store, config...
#   2. PortSentry app unit tests (xcodebuild): notification model, icons, fields.
#   3. Optional (--release): Release build + version check against project.yml.
# The app tests launch the app as their host, and the app allows one instance: quit a
# running Port Sentry first (this script does it for you and relaunches it afterwards).
# Usage: Scripts/run-tests.sh [--core-only] [--release]
set -uo pipefail
cd "$(dirname "$0")/.."
CORE_ONLY=0; RELEASE=0
for a in "$@"; do case "$a" in --core-only) CORE_ONLY=1;; --release) RELEASE=1;; esac; done
fail=0

echo "== 1/3 PortSentryCore =="
( cd PortSentryCore && swift test 2>&1 | grep -E "✘|error:|Test run with" ) || true
( cd PortSentryCore && swift test >/dev/null 2>&1 ) || { echo "FAILED: PortSentryCore"; fail=1; }

if [ "$CORE_ONLY" -eq 0 ]; then
  echo "== 2/3 App unit tests =="
  WAS_RUNNING=0
  if pgrep -x PortSentry >/dev/null; then WAS_RUNNING=1; osascript -e 'tell application "PortSentry" to quit' >/dev/null 2>&1; sleep 2; fi
  out=$(xcodebuild -project PortSentry.xcodeproj -scheme PortSentry -configuration Debug test 2>&1)
  echo "$out" | grep -E "✘|Test run with|TEST (SUCCEEDED|FAILED)"
  echo "$out" | grep -q "TEST SUCCEEDED" || { echo "FAILED: app tests"; fail=1; }
  [ "$WAS_RUNNING" -eq 1 ] && open /Applications/PortSentry.app
fi

if [ "$RELEASE" -eq 1 ]; then
  echo "== 3/3 Release build =="
  xcodebuild -project PortSentry.xcodeproj -scheme PortSentry -configuration Release build 2>&1 | grep -E "error:|BUILD (SUCCEEDED|FAILED)" | grep -v "DVT\|iOSSim"
  DIR=$(xcodebuild -project PortSentry.xcodeproj -scheme PortSentry -configuration Release -showBuildSettings 2>/dev/null | awk '/ TARGET_BUILD_DIR /{print $3}')
  built=$(/usr/libexec/PlistBuddy -c "Print CFBundleShortVersionString" "$DIR/PortSentry.app/Contents/Info.plist")
  want=$(awk -F'"' '/MARKETING_VERSION/{print $2}' project.yml)
  [ "$built" = "$want" ] && echo "version $built matches project.yml" || { echo "FAILED: built $built, project.yml $want"; fail=1; }
  grep -q "^## \[$want\]" CHANGELOG.md && echo "CHANGELOG has $want" || { echo "FAILED: CHANGELOG has no [$want]"; fail=1; }
fi

[ "$fail" -eq 0 ] && echo "ALL TESTS PASSED" || echo "SOME TESTS FAILED"
exit "$fail"
