#!/usr/bin/env python3
"""Minimal privileged packet reader.

This file is deliberately standalone (standard library only, no imports from
the rest of the app) because it is the only part that runs with elevated
privileges. It opens one packet socket, and writes what it sees to stdout as a
classic pcap stream with "Linux cooked v2" (SLL2) framing. It never writes
files, never opens network connections, and exits when stdout or stdin closes.

Run as:  capture_helper.py [snaplen]
"""
import os
import select
import socket
import struct
import sys
import time

ETH_P_ALL = 0x0003
LINKTYPE_SLL2 = 276
PACKET_OUTGOING = 4


def main() -> int:
    snaplen = int(sys.argv[1]) if len(sys.argv) > 1 else 1024
    snaplen = max(96, min(snaplen, 65535))
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM,
                             socket.htons(ETH_P_ALL))
    except PermissionError:
        sys.stderr.write("capture_helper: permission denied opening packet socket\n")
        return 13
    out = sys.stdout.buffer
    out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, snaplen,
                          LINKTYPE_SLL2))
    out.flush()
    stdin_fd = sys.stdin.fileno()
    watch_stdin = not os.isatty(stdin_fd)
    ifindex = {}
    pending = 0
    try:
        while True:
            fds = [sock, stdin_fd] if watch_stdin else [sock]
            ready, _, _ = select.select(fds, [], [], 0.1)
            if not ready:
                if pending:
                    out.flush()
                    pending = 0
                continue
            if stdin_fd in ready:
                if not os.read(stdin_fd, 4096):   # parent went away
                    return 0
                if sock not in ready:
                    continue
            data, (ifname, proto, pkttype, hatype, addr) = sock.recvfrom(65535)
            if pkttype == PACKET_OUTGOING and ifname == "lo":
                continue  # loopback delivers every packet twice
            idx = ifindex.get(ifname)
            if idx is None:
                try:
                    idx = socket.if_nametoindex(ifname)
                except OSError:
                    idx = 0
                ifindex[ifname] = idx
            now = time.time()
            cap = data[:snaplen]
            sll = struct.pack("!HHIHBB8s", proto, 0, idx, hatype, pkttype & 0xFF,
                              min(len(addr), 8), addr[:8].ljust(8, b"\0"))
            out.write(struct.pack("<IIII", int(now), int((now % 1) * 1e6),
                                  len(cap) + 20, len(data) + 20))
            out.write(sll)
            out.write(cap)
            pending += 1
            if pending >= 64:
                out.flush()
                pending = 0
    except (BrokenPipeError, KeyboardInterrupt):
        return 0


if __name__ == "__main__":
    sys.exit(main())
