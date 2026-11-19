#!/usr/bin/env python3
"""NDR phase 3 step 7: WAN -> victim port forwards (TCP 22, 21, 80) via pfSense REST API.
Idempotent: skips forwards whose descr already exists. Never prints the API key."""
import json, ssl, sys, time, urllib.request, urllib.error

def secrets(path="/root/.ndr-secrets"):
    env = {}
    for line in open(path):
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            env[k] = v.strip().strip('"').strip("'")
    return env

E = secrets()
URL, KEY = E["PFSENSE_API_URL"].rstrip("/"), E["PFSENSE_API_KEY"]
CTX = ssl.create_default_context(cafile=E["PFSENSE_CA_FILE"])
VICTIM = "192.168.217.129"
PORTS = [22, 21, 80]

def api(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(URL + path, data=data, method=method,
                                 headers={"x-api-key": KEY, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=60) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        print(f"HTTP {e.code} {method} {path}: {e.read().decode()[:800]}")
        sys.exit(1)

existing = {pf.get("descr") for pf in api("GET", "/api/v2/firewall/nat/port_forwards")["data"]}
changed = False
for p in PORTS:
    descr = f"NDR victim TCP {p}"
    if descr in existing:
        print("exists:", descr); continue
    r = api("POST", "/api/v2/firewall/nat/port_forward", {
        "interface": "wan", "ipprotocol": "inet", "protocol": "tcp",
        "source": "any", "destination": "wan:ip", "destination_port": str(p),
        "target": VICTIM, "local_port": str(p),
        "associated_rule_id": "new", "descr": descr})
    print("created:", descr, "associated_rule_id=", r["data"].get("associated_rule_id"))
    changed = True
if changed:
    print("apply:", api("POST", "/api/v2/firewall/apply").get("status"))
    time.sleep(6)
print("--- port forwards")
for pf in api("GET", "/api/v2/firewall/nat/port_forwards")["data"]:
    print(pf.get("interface"), pf.get("protocol"), pf.get("destination"), pf.get("destination_port"),
          "->", pf.get("target"), pf.get("local_port"), "| rule:", pf.get("associated_rule_id"), "|", pf.get("descr"))
print("--- WAN rules in order")
for i, r in enumerate(x for x in api("GET", "/api/v2/firewall/rules")["data"] if x.get("interface") == ["wan"] or x.get("interface") == "wan"):
    print(i, r.get("type"), r.get("protocol"), "src", r.get("source"), "dst", r.get("destination"), r.get("destination_port"), "|", r.get("descr"))
print("--- apply status:", json.dumps(api("GET", "/api/v2/firewall/apply").get("data")))
