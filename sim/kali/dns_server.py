#!/usr/bin/env python3
"""NDR lab (NT534) - attacker-side DNS server for the DNS tunneling use case.

CHỈ LÀ MÔ PHỎNG CHO LAB NDR. Minimal UDP DNS server on 0.0.0.0:53 (stdlib only).
- Any name under ndr-lab.test -> A 127.0.0.1, TTL 0.
- Anything else -> NXDOMAIN.
- Logs every query and reassembles the base32 labels sent by dns_exfil.py
  (query form: <seq>-<chunk>.exfil.ndr-lab.test) to prove the (random, fake)
  data reached the outside. Summary (chunks, bytes, sha256) is printed after
  5 s of idle and on Ctrl+C.

Port 53 needs privilege: run with `sudo python3 ~/lab/dns_server.py` (chosen over
setcap, which would give every python3 process the capability).
"""
import argparse
import base64
import datetime as dt
import hashlib
import os
import select
import socket
import struct

ZONE = "ndr-lab.test"
LOG = os.path.expanduser("~kali/lab/dns_server.log")


def parse_query(pkt):
    """Return (id, flags, qname, qtype, qclass, end_offset_of_question) or None."""
    if len(pkt) < 12:
        return None
    qid, flags, qd = struct.unpack(">HHH", pkt[:6])
    if qd < 1:
        return None
    i, labels = 12, []
    while True:
        if i >= len(pkt):
            return None
        n = pkt[i]
        if n == 0:
            i += 1
            break
        if n & 0xC0:
            return None  # no compression in queries we accept
        labels.append(pkt[i + 1:i + 1 + n].decode("ascii", "replace"))
        i += 1 + n
    if i + 4 > len(pkt):
        return None
    qtype, qclass = struct.unpack(">HH", pkt[i:i + 4])
    return qid, flags, ".".join(labels), qtype, qclass, i + 4


def build_reply(pkt, q):
    qid, flags, qname, qtype, qclass, end = q
    question = pkt[12:end]
    in_zone = qname.lower() == ZONE or qname.lower().endswith("." + ZONE)
    rd = flags & 0x0100
    if in_zone:
        rflags = 0x8400 | rd           # QR, AA, rcode 0
        answers = b""
        an = 0
        if qtype in (1, 255):          # A / ANY
            answers = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 0, 4) + socket.inet_aton("127.0.0.1")
            an = 1
    else:
        rflags = 0x8403 | rd           # NXDOMAIN
        answers, an = b"", 0
    return struct.pack(">HHHHHH", qid, rflags, 1, an, 0, 0) + question + answers


class Reassembler:
    def __init__(self):
        self.chunks = {}

    def add(self, qname):
        parts = qname.lower().split(".")
        if len(parts) < 4 or "-" not in parts[0]:
            return None
        seq, chunk = parts[0].split("-", 1)
        if not seq.isdigit():
            return None
        self.chunks[int(seq)] = chunk.upper()
        return int(seq)

    def summary(self):
        if not self.chunks:
            return None
        n = 0
        while n in self.chunks:
            n += 1
        b32 = "".join(self.chunks[i] for i in range(n))
        try:  # complete stream (last chunk received) decodes with padding ...
            data = base64.b32decode(b32 + "=" * (-len(b32) % 8))
        except Exception:  # noqa: BLE001  ... a cut-off prefix: decode whole 8-char groups only
            data = base64.b32decode(b32[: len(b32) // 8 * 8])
        return (f"chunks={len(self.chunks)} contiguous=0..{n - 1} max_seq={max(self.chunks)} "
                f"decoded_bytes={len(data)} sha256={hashlib.sha256(data).hexdigest()} "
                f"first16={data[:16].hex()}")


def log(line):
    line = f"{dt.datetime.now().isoformat(timespec='milliseconds')} {line}"
    print(line, flush=True)
    try:
        with open(LOG, "a") as f:
            f.write(line + "\n")
    except OSError:
        pass


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--port", type=int, default=53)
    a = ap.parse_args()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", a.port))
    log(f"dns_server (lab simulation) on 0.0.0.0:{a.port}/udp zone={ZONE} log={LOG}")
    ra, dirty = Reassembler(), False
    try:
        while True:
            r, _, _ = select.select([s], [], [], 5)
            if not r:
                if dirty:
                    log("SUMMARY " + (ra.summary() or "no chunks"))
                    ra, dirty = Reassembler(), False
                continue
            pkt, addr = s.recvfrom(4096)
            q = parse_query(pkt)
            if not q:
                continue
            seq = ra.add(q[2]) if q[2].lower().endswith("." + ZONE) else None
            dirty = dirty or seq is not None
            log(f"src={addr[0]} qtype={q[3]} qname={q[2]} len={len(q[2])}" + (f" seq={seq}" if seq is not None else ""))
            s.sendto(build_reply(pkt, q), addr)
    except KeyboardInterrupt:
        if dirty:
            log("SUMMARY " + (ra.summary() or "no chunks"))
        log("stopped")


if __name__ == "__main__":
    main()
