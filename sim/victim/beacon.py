#!/usr/bin/env python3
"""NDR lab (NT534) - C2 beaconing SIMULATION (victim side).

CHỈ LÀ MÔ PHỎNG CHO LAB NDR.
- Sends one small HTTP GET to http://<target>:<port>/api/v1/task?id=<host-id>
  every --interval seconds (+/- --jitter), User-Agent "ndr-sim-beacon/1.0".
- Only contacts the IP given with --target. The response body is printed and
  discarded: NOTHING received is ever executed or interpreted.
- Stops by itself after --duration seconds (default 300, hard max 1800).
- No persistence: run by hand only (no service, cron or timer).
"""
import argparse
import hashlib
import ipaddress
import random
import socket
import sys
import time
import urllib.error
import urllib.request

MAX_DURATION = 1800


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--target", required=True, help="IP of the lab C2 listener (Kali)")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--interval", type=float, default=10.0)
    ap.add_argument("--jitter", type=float, default=1.0)
    ap.add_argument("--duration", type=int, default=300)
    a = ap.parse_args()
    target = str(ipaddress.ip_address(a.target))           # IP only, no hostnames
    if not 0 < a.duration <= MAX_DURATION:
        sys.exit(f"--duration must be 1..{MAX_DURATION} s")
    if a.interval < 1 or a.jitter < 0 or a.jitter >= a.interval:
        sys.exit("need --interval >= 1 and 0 <= --jitter < --interval")
    host_id = hashlib.sha1(socket.gethostname().encode()).hexdigest()[:12]
    url = f"http://{target}:{a.port}/api/v1/task?id={host_id}"
    end = time.monotonic() + a.duration
    n = ok = 0
    print(f"[sim] beacon -> {url} every {a.interval}+/-{a.jitter} s for {a.duration} s", flush=True)
    while time.monotonic() < end:
        n += 1
        t0 = time.strftime("%H:%M:%S")
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "ndr-sim-beacon/1.0"})
            with urllib.request.urlopen(req, timeout=3) as r:
                body = r.read(256)
            ok += 1
            print(f"{t0} #{n} HTTP {r.status} {body[:60]!r} (ignored)", flush=True)
        except (urllib.error.URLError, OSError) as e:
            print(f"{t0} #{n} failed: {getattr(e, 'reason', e)}", flush=True)
        sleep = a.interval + random.uniform(-a.jitter, a.jitter)
        time.sleep(max(0.0, min(sleep, end - time.monotonic())))
    print(f"[sim] done: {n} beacons, {ok} answered", flush=True)


if __name__ == "__main__":
    main()
