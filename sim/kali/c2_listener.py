#!/usr/bin/env python3
"""NDR lab (NT534) - fake "C2 server" for the beaconing use case.

CHỈ LÀ MÔ PHỎNG CHO LAB NDR. Minimal HTTP server on 0.0.0.0:8080 (stdlib only).
Every request gets 200 + {"cmd":"sleep"}; it never sends a real command and the
beacon client never executes anything it receives. Logs time, source IP and path
of each request to stdout and ~/lab/c2_listener.log. Run by hand, stop with Ctrl+C.
"""
import argparse
import datetime as dt
import http.server
import os
import sys

LOG = os.path.expanduser("~/lab/c2_listener.log")


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""

    def do_GET(self):
        body = b'{"cmd":"sleep"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        line = (f"{dt.datetime.now().isoformat(timespec='milliseconds')} src={self.client_address[0]} "
                f"method={self.command} path={self.path} ua={self.headers.get('User-Agent', '-')!r}")
        print(line, flush=True)
        with open(LOG, "a") as f:
            f.write(line + "\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--port", type=int, default=8080)
    a = ap.parse_args()
    srv = http.server.ThreadingHTTPServer(("0.0.0.0", a.port), Handler)
    print(f"c2_listener (lab simulation) listening on 0.0.0.0:{a.port}, log {LOG}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("stopped", file=sys.stderr)


if __name__ == "__main__":
    main()
