#!/usr/bin/env python3
"""NDR: manage one IP in a pfSense NDR alias via REST API (KeyAuth, pinned CA). Never prints the API key.

Usage: ndr-blocked-ips.py [--alias blocked_ips|blocked_dst_ips] show | add <ip> | remove <ip>
                                                              | states <ip> | kill-states <ip>
  --alias        default blocked_ips (block SOURCE from WAN/LAN); blocked_dst_ips = LAN egress DESTINATION
  states         list pf states whose source or destination is <ip>
  kill-states    kill those states (DELETE /api/v2/firewall/states with a query; never without one,
                 an empty query/all=true would reset the whole state table)

RESTAPI quirk (verified 2026-11-22): when a request carries `Content-Type: application/json`
the package reads parameters ONLY from the body, so a GET with query-string filters + that
header silently returns ALL objects. So: Content-Type only when there is a body; GET filters in
the query string; DELETE filters in the JSON body; and every state is checked client-side
before and after deletion.
"""
import argparse, ipaddress, json, ssl, sys, time, urllib.parse, urllib.request, urllib.error

E = dict(l.strip().split("=", 1) for l in open("/root/.ndr-secrets") if "=" in l and not l.startswith("#"))
URL, KEY = E["PFSENSE_API_URL"].rstrip("/"), E["PFSENSE_API_KEY"]
CTX = ssl.create_default_context(cafile=E["PFSENSE_CA_FILE"])
ALIASES = ("blocked_ips", "blocked_dst_ips")


def api(method, path, body=None):
    req = urllib.request.Request(URL + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers=dict({"x-api-key": KEY}, **({"Content-Type": "application/json"} if body is not None else {})))
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=60) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        sys.exit(f"HTTP {e.code} {method} {path}: {e.read().decode()[:600]}")


def alias(name):
    for a in api("GET", "/api/v2/firewall/aliases")["data"]:
        if a["name"] == name:
            return a
    sys.exit(f"alias {name} not found")


def apply():
    api("POST", "/api/v2/firewall/apply")
    for _ in range(15):
        time.sleep(1)
        st = api("GET", "/api/v2/firewall/apply")["data"]
        if st.get("applied") and not st.get("pending_subsystems"):
            return st
    return st


def state_queries(ip):
    """Exact-IP queries (field values are 'ip:port' for tcp/udp, plain 'ip' otherwise)."""
    for field in ("source", "destination"):
        yield {f"{field}__startswith": f"{ip}:"}
        yield {field: ip}


def involves(s, ip):
    return any(str(s.get(f) or "").split(":")[0] == ip for f in ("source", "destination"))


def states(ip, kill=False):
    out = []
    for q in state_queries(ip):
        assert q, "never send a state query without a filter"
        found = api("GET", "/api/v2/firewall/states?" + urllib.parse.urlencode(dict(q, limit=0)))["data"] or []
        bad = [s for s in found if not involves(s, ip)]
        if bad:
            sys.exit(f"ABORT: filter {q} returned {len(bad)} unrelated state(s); nothing deleted")
        if kill and found:
            gone = api("DELETE", "/api/v2/firewall/states", q)["data"] or []
            bad = [s for s in gone if not involves(s, ip)]
            if bad:
                print(f"WARNING: delete {q} also hit unrelated states: {bad}", file=sys.stderr)
            found = gone
        out += found
    return out


ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
ap.add_argument("--alias", default="blocked_ips", choices=ALIASES)
ap.add_argument("cmd", nargs="?", default="show", choices=("show", "add", "remove", "states", "kill-states"))
ap.add_argument("ip", nargs="?")
args = ap.parse_args()

if args.cmd in ("states", "kill-states"):
    ip = str(ipaddress.ip_address(args.ip))
    res = states(ip, kill=args.cmd == "kill-states")
    for s in res:
        print(f'  {s.get("interface")} {s.get("protocol")} {s.get("source")} -> {s.get("destination")} {s.get("state")}')
    print(f"{len(res)} state(s) {'killed' if args.cmd == 'kill-states' else 'found'} for {ip}")
    sys.exit(0)

a = alias(args.alias)
addr, det = list(a.get("address") or []), list(a.get("detail") or [])
if args.cmd in ("add", "remove"):
    ip = str(ipaddress.ip_address(args.ip))
    if args.cmd == "add" and ip not in addr:
        addr.append(ip); det.append(f"NDR test block {time.strftime('%Y-%m-%d %H:%M')}")
    elif args.cmd == "remove" and ip in addr:
        i = addr.index(ip); addr.pop(i)
        if i < len(det): det.pop(i)
    det = det[:len(addr)]
    api("PATCH", "/api/v2/firewall/alias", {"id": a["id"], "address": addr, "detail": det})
    print("apply:", json.dumps(apply()))
    a = alias(args.alias)
print(json.dumps({"id": a["id"], "name": a["name"], "type": a["type"], "address": a.get("address"), "detail": a.get("detail")}))
