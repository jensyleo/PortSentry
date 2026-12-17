#!/usr/bin/env python3
"""Sends one ICMPv4 message of each kind to a host, to exercise PortSentry's ICMP types.

Run it on ANOTHER machine as root (raw sockets need it):

    sudo python3 send-icmp.py <target-ip> [kind ...]

Kinds: echo timestamp info mask unreachable timeexceeded redirect router all (default)
The error kinds (unreachable, timeexceeded, redirect) embed a fake original datagram,
as real routers do. Intended for testing a machine you own.
"""
import socket
import struct
import sys
import time


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def icmp(type_: int, code: int, rest: bytes) -> bytes:
    header = struct.pack("!BBHI", type_, code, 0, 0)[:4] + rest
    return header[:2] + struct.pack("!H", checksum(header)) + header[4:]


def inner_datagram(target: str) -> bytes:
    """A made-up original IP header + 8 bytes, as carried by ICMP error messages."""
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28, 1, 0, 64, 17, 0,
                     socket.inet_aton(target), socket.inet_aton("203.0.113.9"))
    return ip + struct.pack("!HHHH", 5000, 53, 8, 0)


def build(kind: str, target: str) -> bytes:
    ident, seq = 0x5053, 1
    ping = struct.pack("!HH", ident, seq)
    if kind == "echo":
        return icmp(8, 0, ping + b"portsentry")
    if kind == "timestamp":
        return icmp(13, 0, ping + struct.pack("!III", 0, 0, 0))
    if kind == "info":
        return icmp(15, 0, ping)
    if kind == "mask":
        return icmp(17, 0, ping + struct.pack("!I", 0))
    if kind == "unreachable":
        return icmp(3, 1, struct.pack("!I", 0) + inner_datagram(target))
    if kind == "timeexceeded":
        return icmp(11, 0, struct.pack("!I", 0) + inner_datagram(target))
    if kind == "redirect":
        return icmp(5, 1, socket.inet_aton("203.0.113.1") + inner_datagram(target))
    if kind == "router":
        return icmp(10, 0, struct.pack("!I", 0))
    raise SystemExit("unknown kind: " + kind)


def main() -> None:
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    target = sys.argv[1]
    kinds = sys.argv[2:] or ["all"]
    if "all" in kinds:
        kinds = ["echo", "timestamp", "info", "mask", "unreachable", "timeexceeded", "redirect", "router"]
    sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    for kind in kinds:
        sock.sendto(build(kind, target), (target, 0))
        print("sent", kind)
        time.sleep(3)   # past PortSentry's 2 s wait, so each one gets its own row


if __name__ == "__main__":
    main()
