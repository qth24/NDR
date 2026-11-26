#!/usr/bin/env python3
"""Phase 6: alias blocked_dst_ips + one LAN rule blocking egress to it (pfSense REST API v2).

Run as root on ELK. Reads PFSENSE_* from /root/.ndr-secrets (never printed), TLS
verified with the lab CA. Idempotent: creates only what is missing.

The rule is created with POST /api/v2/firewall/rule and the generic request field
`placement` (index in the global filter rule list, RESTAPI Core/Model.inc
set_placement) so that it lands directly after "NDR block blocked_ips (LAN)".
PUT /api/v2/firewall/rules (replace all) is deliberately NOT used: it would drop
the read-only `associated_rule_id` of the port-forward pass rules.
"""
import json, ssl, sys, time, urllib.error, urllib.request

sec = dict(l.strip().split("=", 1) for l in open("/root/.ndr-secrets") if l.startswith("PFSENSE_"))
BASE, KEY = sec["PFSENSE_API_URL"].rstrip("/"), sec["PFSENSE_API_KEY"]
CTX = ssl.create_default_context(cafile=sec["PFSENSE_CA_FILE"])

ALIAS = {"name": "blocked_dst_ips", "type": "host", "descr": "NDR: C2/exfil destinations (auto, TTL)",
         "address": [], "detail": []}
RULE_DESCR = "NDR block blocked_dst_ips (LAN egress)"
AFTER_DESCR = "NDR block blocked_ips (LAN)"
RULE = {"type": "block", "interface": ["lan"], "ipprotocol": "inet", "protocol": None,
        "source": "any", "destination": "blocked_dst_ips", "log": True, "descr": RULE_DESCR}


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


def lan_rules():
    return [r for r in api("GET", "/api/v2/firewall/rules?limit=0")["data"] if "lan" in r["interface"]]


# 1. alias
if any(a["name"] == ALIAS["name"] for a in api("GET", "/api/v2/firewall/aliases")["data"]):
    print("alias blocked_dst_ips exists")
else:
    api("POST", "/api/v2/firewall/alias", ALIAS)
    print("alias blocked_dst_ips created")

# 2. rule, placed right after the LAN source block
rules = api("GET", "/api/v2/firewall/rules?limit=0")["data"]
if any(r.get("descr") == RULE_DESCR for r in rules):
    print("rule exists")
else:
    after = [r for r in rules if r.get("descr") == AFTER_DESCR]
    if len(after) != 1:
        sys.exit(f"cannot find unique rule {AFTER_DESCR!r}; stop")
    pos = after[0]["id"] + 1
    res = api("POST", "/api/v2/firewall/rule", dict(RULE, placement=pos))["data"]
    print(f"rule created id={res['id']} (requested placement {pos})")

# 3. apply and wait
api("POST", "/api/v2/firewall/apply", {})
for _ in range(20):
    time.sleep(1)
    st = api("GET", "/api/v2/firewall/apply")["data"]
    if st.get("applied") and not st.get("pending_subsystems"):
        break
print("apply:", json.dumps(st))

# 4. verify LAN order: block src blocked_ips < block dst blocked_dst_ips < first LAN pass
lan = lan_rules()
for r in lan:
    print(f'  id={r["id"]:2} {r["type"]:5} {r["source"]} -> {r["destination"]} log={bool(r.get("log"))} "{r.get("descr")}"')
idx = {r.get("descr"): i for i, r in enumerate(lan)}
first_pass = min(i for i, r in enumerate(lan) if r["type"] == "pass")
ok = idx[AFTER_DESCR] < idx[RULE_DESCR] < first_pass
print("ORDER OK" if ok else "ORDER WRONG - fix in GUI: Firewall > Rules > LAN")
sys.exit(0 if ok else 2)
