#!/bin/bash
# Live traffic scenarios. Run it FROM ANOTHER MAC on the same network, aimed at the Mac that
# runs Port Sentry (own-IP traffic stays on loopback and is never captured).
# Needs nmap and nping (brew install nmap).
#
#   Scripts/live-traffic.sh <target-ip> [open-tcp-port] [closed-tcp-port] [closed-udp-port]
#
# Open port: something must listen on the target, e.g. on the target Mac:  nc -l 8000
# Afterwards, on the target Mac:  Scripts/verify-live.sh <this-mac-ip> <printed-start-epoch>
set -u
TARGET=${1:?usage: live-traffic.sh <target-ip> [open-port] [closed-port] [closed-udp-port]}
OPEN=${2:-8000}; CLOSED=${3:-8999}; UDPCLOSED=${4:-9998}
START=$(date +%s)
echo "start-epoch: $START"
step() { echo "-- $1"; sleep 4; }

step "T01 TCP accepted (port $OPEN)";            nc -z -w 2 "$TARGET" "$OPEN"
step "T02 TCP rejected (port $CLOSED)";          nc -z -w 2 "$TARGET" "$CLOSED"
step "T03 scan probe NULL";                      sudo nmap -sN -p "$CLOSED" -Pn "$TARGET" >/dev/null
step "T04 scan probe FIN";                       sudo nmap -sF -p "$CLOSED" -Pn "$TARGET" >/dev/null
step "T05 scan probe XMAS";                      sudo nmap -sX -p "$CLOSED" -Pn "$TARGET" >/dev/null
step "T06 UDP rejected (port $UDPCLOSED)";       echo hi | nc -u -w 2 "$TARGET" "$UDPCLOSED"
step "T07 ICMP echo (ping)";                     ping -c 2 "$TARGET" >/dev/null
step "T08 ICMP informational (type 3)";          sudo nping --icmp --icmp-type 3 -c 1 "$TARGET" >/dev/null
step "T11 ICMP timestamp request (13)";       sudo nping --icmp --icmp-type 13 -c 1 "$TARGET" >/dev/null
step "T12 ICMP information request (15)";     sudo nping --icmp --icmp-type 15 -c 1 "$TARGET" >/dev/null
step "T13 ICMP address mask request (17)";    sudo nping --icmp --icmp-type 17 -c 1 "$TARGET" >/dev/null
step "T14 ICMP time exceeded (11)";           sudo nping --icmp --icmp-type 11 -c 1 "$TARGET" >/dev/null
step "T15 ICMP redirect (5)";                 sudo nping --icmp --icmp-type 5 -c 1 "$TARGET" >/dev/null
step "T16 ICMP router solicitation (10)";     sudo nping --icmp --icmp-type 10 -c 1 "$TARGET" >/dev/null
step "T09 port scan detection (ports 1-40)";     sudo nmap -sS -p 1-40 -Pn -T4 "$TARGET" >/dev/null
step "T10 flood detection (60 SYNs at 120/s)";   sudo nping --tcp-connect --rate 120 -c 60 -p "$CLOSED" "$TARGET" >/dev/null
echo "done. Port Sentry should now hold the rows listed in TESTING.txt (L1-L10)."
echo "start-epoch: $START"
