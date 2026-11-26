#!/usr/bin/env python3
"""Create/update the NDR detection rules in Kibana (Detection Engine API). Run as root on ELK."""
import base64, json, ssl, urllib.request, urllib.error
E = dict(l.strip().split("=", 1) for l in open("/root/.ndr-secrets") if "=" in l and not l.startswith("#"))
KB = "https://192.168.230.131:5601"
CTX = ssl.create_default_context(cafile="/etc/kibana/certs/kibana-ui-ca.crt")
AUTH = "Basic " + base64.b64encode(f"elastic:{E['ELASTIC_PASSWORD']}".encode()).decode()

def api(method, path, body=None):
    req = urllib.request.Request(KB + path, method=method, data=json.dumps(body).encode() if body else None,
                                 headers={"Authorization": AUTH, "kbn-xsrf": "ndr", "elastic-api-version": "2023-10-31",
                                          "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=60) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")

T1110 = [{"framework": "MITRE ATT&CK",
          "tactic": {"id": "TA0006", "name": "Credential Access", "reference": "https://attack.mitre.org/tactics/TA0006/"},
          "technique": [{"id": "T1110", "name": "Brute Force", "reference": "https://attack.mitre.org/techniques/T1110/",
                         "subtechnique": [{"id": "T1110.001", "name": "Password Guessing",
                                           "reference": "https://attack.mitre.org/techniques/T1110/001/"}]}]}]
T1046 = [{"framework": "MITRE ATT&CK",
          "tactic": {"id": "TA0007", "name": "Discovery", "reference": "https://attack.mitre.org/tactics/TA0007/"},
          "technique": [{"id": "T1046", "name": "Network Service Discovery",
                         "reference": "https://attack.mitre.org/techniques/T1046/"}]}]
def _tactic(tid, name):
    return {"id": tid, "name": name, "reference": f"https://attack.mitre.org/tactics/{tid}/"}

def _tech(tid, name, subs=()):
    t = {"id": tid, "name": name, "reference": f"https://attack.mitre.org/techniques/{tid}/"}
    if subs:
        t["subtechnique"] = [{"id": s, "name": n, "reference": f"https://attack.mitre.org/techniques/{s.replace('.', '/')}/"}
                             for s, n in subs]
    return t

T1071 = _tech("T1071", "Application Layer Protocol")
C2_WEB = [{"framework": "MITRE ATT&CK", "tactic": _tactic("TA0011", "Command and Control"),
           "technique": [_tech("T1071", "Application Layer Protocol", [("T1071.001", "Web Protocols")])]}]
DNS_TUN = [{"framework": "MITRE ATT&CK", "tactic": _tactic("TA0011", "Command and Control"),
            "technique": [_tech("T1071", "Application Layer Protocol", [("T1071.004", "DNS")])]},
           {"framework": "MITRE ATT&CK", "tactic": _tactic("TA0010", "Exfiltration"),
            "technique": [_tech("T1048", "Exfiltration Over Alternative Protocol",
                                [("T1048.003", "Exfiltration Over Unencrypted Non-C2 Protocol")])]}]
INTEL = [{"framework": "MITRE ATT&CK", "tactic": _tactic("TA0011", "Command and Control"), "technique": [T1071]}]
# Suricata false positive caused by DVWA's response headers (phase 3/5): SID 2221036
SURICATA_FP_SIDS = [2221036]

COMMON = {"enabled": True, "interval": "1m", "from": "now-120s", "index": ["filebeat-*"], "language": "kuery",
          "max_signals": 100, "author": ["NDR lab"], "license": "lab"}

RULES = [
    dict(COMMON, rule_id="ndr-ssh-bruteforce", name="NDR - SSH brute force", type="query",
         query='event.dataset:"zeek.notice" and zeek.notice.note:"NDR::SSH_Bruteforce"',
         description="Zeek NDR::SSH_Bruteforce notice: >=10 unsuccessful SSH connections from one source in 60 s.",
         severity="high", risk_score=73, threat=T1110, tags=["ndr-auto-block", "NDR", "brute-force", "ssh"]),
    dict(COMMON, rule_id="ndr-ftp-bruteforce", name="NDR - FTP brute force", type="query",
         query='event.dataset:"zeek.notice" and zeek.notice.note:"NDR::FTP_Bruteforce"',
         description="Zeek NDR::FTP_Bruteforce notice: >=10 FTP 530 replies to one source in 60 s.",
         severity="high", risk_score=73, threat=T1110, tags=["ndr-auto-block", "NDR", "brute-force", "ftp"]),
    dict(COMMON, rule_id="ndr-port-scan-wan", name="NDR - Port scan (WAN)", type="threshold", **{"from": "now-70s"},
         query='event.dataset:"pfsense.firewall" and event.action:"block"',
         threshold={"field": ["source.ip"], "value": 1, "cardinality": [{"field": "destination.port", "value": 50}]},
         description="pfSense blocked packets from one source to >=50 distinct destination ports within the lookback (~60 s).",
         severity="medium", risk_score=47, threat=T1046, tags=["ndr-auto-block", "NDR", "port-scan"]),
    dict(COMMON, rule_id="ndr-port-scan-internal", name="NDR - Port scan (internal)", type="query",
         query='event.dataset:"zeek.notice" and zeek.notice.note:"NDR::Port_Scan"',
         description="Zeek NDR::Port_Scan notice: one LAN/MGMT source contacted >=20 distinct ports in 60 s (traffic not via pfSense, alert only).",
         severity="medium", risk_score=47, threat=T1046, tags=["ndr-alert-only", "NDR", "port-scan"]),
    # ---- phase 6: egress use cases; response blocks the DESTINATION (destination.ip) ----
    dict(COMMON, rule_id="ndr-c2-beaconing", name="NDR - C2 beaconing", type="query",
         query='event.dataset:"zeek.notice" and zeek.notice.note:"NDR::C2_Beacon"',
         description="Zeek NDR::C2_Beacon notice: a LAN host made >=8 connections within 5 min to one external "
                     "host:port with regular intervals (CV < 0.2, mean 2-300 s). source.ip = infected host, "
                     "destination.ip = C2 server (auto-blocked as destination).",
         severity="high", risk_score=73, threat=C2_WEB, tags=["ndr-auto-block-dst", "NDR", "c2", "beaconing"]),
    dict(COMMON, rule_id="ndr-dns-tunneling", name="NDR - DNS tunneling", type="query",
         query='event.dataset:"zeek.notice" and zeek.notice.note:"NDR::DNS_Tunneling"',
         description="Zeek NDR::DNS_Tunneling notice: >=30 distinct names or >=5 long high-entropy labels under "
                     "one base domain (zeek.notice.sub) within 60 s. source.ip = infected host, destination.ip = "
                     "DNS server asked (auto-blocked as destination).",
         severity="high", risk_score=73, threat=DNS_TUN, tags=["ndr-auto-block-dst", "NDR", "dns-tunneling", "exfiltration"]),
    dict(COMMON, rule_id="ndr-threat-intel", name="NDR - Threat intel match", type="query",
         query='event.dataset:"zeek.notice" and zeek.notice.note:"Intel::Notice"',
         description="Zeek Intel framework hit (intel.dat: lab C2 IP, ndr-lab.test incl. subdomains). "
                     "zeek.notice.sub = indicator. Alert only.",
         severity="medium", risk_score=47, threat=INTEL, tags=["ndr-alert-only", "NDR", "threat-intel"]),
    dict(COMMON, rule_id="ndr-suricata-alert", name="NDR - Suricata alert", type="query",
         query='event.dataset:"suricata.eve" and event.kind:"alert" and not suricata.eve.alert.signature_id:('
               + " or ".join(str(s) for s in SURICATA_FP_SIDS) + ")",
         description="Any Suricata signature alert (rule.name = signature) except known false positives "
                     f"(SID {', '.join(map(str, SURICATA_FP_SIDS))}: DVWA excessive header repetition). Alert only.",
         severity="low", risk_score=21, threat=[], tags=["ndr-alert-only", "NDR", "suricata"]),
]

for r in RULES:
    st, cur = api("GET", f"/api/detection_engine/rules?rule_id={r['rule_id']}")
    if st == 200:
        st, res = api("PUT", "/api/detection_engine/rules", r)
        verb = "updated"
    else:
        st, res = api("POST", "/api/detection_engine/rules", r)
        verb = "created"
    print(st, verb, r["name"], res.get("id", ""), res.get("message", "")[:300] if st >= 300 else "")
