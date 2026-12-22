#!/bin/bash
# Checks the events Port Sentry recorded for the scenarios of live-traffic.sh.
# Run on the Mac that runs Port Sentry, after live-traffic.sh finished on the other Mac.
#   Scripts/verify-live.sh <source-ip> <start-epoch> [open-port] [closed-port] [closed-udp-port] [--detections]
set -u
SRC=${1:?usage: verify-live.sh <source-ip> <start-epoch> [open] [closed] [udp-closed]}
SINCE=${2:?start epoch from live-traffic.sh}
OPEN=${3:-8000}; CLOSED=${4:-8999}; UDPCLOSED=${5:-9998}
DB="$HOME/Library/Application Support/PortSentry/events.sqlite"
[ -f "$DB" ] || { echo "no database at $DB"; exit 2; }
pass=0; failn=0
count() { sqlite3 "$DB" "SELECT COUNT(*) FROM events WHERE src_ip='$SRC' AND timestamp >= $SINCE AND $1;"; }
check() { # name, sql condition, minimum
  local n; n=$(count "$2")
  if [ "$n" -ge "${3:-1}" ]; then echo "PASS  $1 ($n)"; pass=$((pass+1)); else echo "FAIL  $1 (found $n, need ${3:-1})"; failn=$((failn+1)); fi
}
check "T01 TCP accepted"        "protocol='TCP' AND action='Accepted' AND dst_port=$OPEN"
check "T02 TCP rejected"        "protocol='TCP' AND action='Rejected' AND dst_port=$CLOSED"
check "T03 scan probe NULL"     "protocol='TCP' AND detail LIKE 'Scan probe: NULL%'"
check "T04 scan probe FIN"      "protocol='TCP' AND detail LIKE 'Scan probe: FIN%'"
check "T05 scan probe XMAS"     "protocol='TCP' AND detail LIKE 'Scan probe: XMAS%'"
check "T06 UDP rejected"        "protocol='UDP' AND action='Rejected' AND dst_port=$UDPCLOSED"
check "T07 ICMP echo answered"  "protocol='ICMP' AND detail LIKE '%echo request%' AND action IN ('Accepted','No response')"
check "T08 ICMP informational"  "protocol='ICMP' AND detail LIKE '%destination unreachable%'"
check "T11 ICMP timestamp"      "protocol='ICMP' AND detail LIKE '%timestamp%'"
check "T12 ICMP information"    "protocol='ICMP' AND detail LIKE '%information%'"
check "T13 ICMP address mask"   "protocol='ICMP' AND detail LIKE '%mask%'"
check "T14 ICMP time exceeded"  "protocol='ICMP' AND detail LIKE '%time exceeded%'"
check "T15 ICMP redirect"       "protocol='ICMP' AND detail LIKE '%redirect%'"
check "T16 ICMP router discovery" "protocol='ICMP' AND detail LIKE '%router%'"
# T09 / T10 need the DetectionEngine in the pipeline, which 1.4.0 does not wire (see
# ROADMAP-2.0.txt, item 0). Pass --detections once it is.
if [ "${6:-}" = "--detections" ]; then
  check "T09 port scan detected"  "action='Port Scan'"
  check "T10 flood detected"      "action='Flood'"
else
  echo "SKIP  T09 port scan / T10 flood (detection engine not wired yet)"
fi
echo "interface recorded on every row: $(sqlite3 "$DB" "SELECT COUNT(*) FROM events WHERE src_ip='$SRC' AND timestamp >= $SINCE AND (interface IS NULL OR interface='');") row(s) without one"
echo "passed $pass, failed $failn"
[ "$failn" -eq 0 ]
