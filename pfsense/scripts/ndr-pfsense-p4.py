#!/usr/bin/env python3
"""P4: NAT outbound, alias blocked_ips, thứ tự rule WAN/LAN/MGMT qua pfSense REST API v2.
Đọc PFSENSE_* từ /root/.ndr-secrets. Chạy lại được (idempotent)."""
import json, ssl, sys, urllib.request

sec = dict(l.strip().split("=", 1) for l in open("/root/.ndr-secrets") if l.startswith("PFSENSE_"))
BASE, KEY = sec["PFSENSE_API_URL"], sec["PFSENSE_API_KEY"]
CTX = ssl.create_default_context(cafile=sec["PFSENSE_CA_FILE"])


def api(method, path, body=None):
    req = urllib.request.Request(BASE + path, method=method,
                                 data=None if body is None else json.dumps(body).encode(),
                                 headers={"x-api-key": KEY, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=120) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        d = json.load(e)
        sys.exit(f"{method} {path} -> {d.get('code')} {d.get('response_id')} {d.get('message')}")


# 1. NAT outbound
mode = api("GET", "/api/v2/firewall/nat/outbound/mode")["data"]["mode"]
print("NAT outbound mode:", mode)
if mode != "automatic":
    sys.exit("NAT outbound is not automatic; stop and ask")

# 2. alias blocked_ips
aliases = api("GET", "/api/v2/firewall/aliases")["data"]
if not any(a["name"] == "blocked_ips" for a in aliases):
    api("POST", "/api/v2/firewall/alias", {"name": "blocked_ips", "type": "host",
                                           "descr": "NDR auto-block (managed by ELK response script)", "address": []})
    print("alias blocked_ips created")
else:
    print("alias blocked_ips exists")

# 3. rules
RO = {"id", "tracker", "created_time", "created_by", "updated_time", "updated_by", "associated_rule_id"}
rules = [{k: v for k, v in r.items() if k not in RO and v is not None} for r in api("GET", "/api/v2/firewall/rules")["data"]]
ours = {"NDR block blocked_ips (WAN)", "NDR block blocked_ips (LAN)", "NDR block LAN to MGMT"}
rules = [r for r in rules if r.get("descr") not in ours]

def on(r, ifc):
    return ifc in r.get("interface", []) and not r.get("floating")

wan_block = {"type": "block", "interface": ["wan"], "ipprotocol": "inet", "source": "blocked_ips",
             "destination": "any", "log": True, "descr": "NDR block blocked_ips (WAN)"}
lan_block = {"type": "block", "interface": ["lan"], "ipprotocol": "inet", "source": "blocked_ips",
             "destination": "any", "log": True, "descr": "NDR block blocked_ips (LAN)"}
lan_mgmt = {"type": "block", "interface": ["lan"], "ipprotocol": "inet", "source": "lan",
            "destination": "opt1", "log": True, "descr": "NDR block LAN to MGMT"}

others = [r for r in rules if not on(r, "wan") and not on(r, "lan")]
new = ([wan_block] + [r for r in rules if on(r, "wan")]
       + [lan_block, lan_mgmt] + [r for r in rules if on(r, "lan")]
       + others)
api("PUT", "/api/v2/firewall/rules", new)
api("POST", "/api/v2/firewall/apply", {})
print("rules applied")

for r in api("GET", "/api/v2/firewall/rules")["data"]:
    print(f'  {",".join(r["interface"]):5} {r["type"]:5} {r.get("ipprotocol"):5} {str(r.get("protocol") or "any"):4} '
          f'{r["source"]} -> {r["destination"]}  log={bool(r.get("log"))}  "{r.get("descr")}"')
