# NDR with Zeek, Suricata and ELK

A Network Detection and Response (NDR): Zeek, Suricata and the Elastic Stack detect attacks, and pfSense blocks the attacker automatically.

## Problem and scope

**What we detect.** Six demo attack scenarios, each covered at one or more of three detection layers:

| Scenario | Network (Zeek logs) | Behavior (Zeek scripts / Kibana rules) | Signature (Suricata ET Open) |
|---|---|---|---|
| Port scan | ✓ | ✓ | ✓ |
| SSH/FTP brute force | ✓ | ✓ | ✓ |
| C2 beaconing | ✓ | ✓ (periodic connections) | ✓ |
| Lateral movement over SMB | ✓ | ✓ | ✓ |
| Data exfiltration via DNS tunneling | ✓ | ✓ (query length / volume) | ✓ |

Kibana alerts are mapped to MITRE ATT&CK.

**In scope**
- Passive monitoring of LAN traffic. The sensor receives a mirrored copy and is not inline.
- Central storage and alerting in Elasticsearch and Kibana. Index lifecycle: hot, then warm, then cold, deleted after 12 months.
- Automated response through pfSense. `ndr-response` verifies temporary blocks in `blocked_ips` for WAN sources and in `blocked_dst_ips` for C2 or DNS tunneling destinations. The default block TTL is 600 seconds.
- Incident tracking in Elastic Security Cases. The `ndr-cases` worker on ELK links the original alert and records response outcomes, including verified blocking and release.

**Out of scope and known limits**
- **pfSense cannot block LAN ↔ LAN attacks** (for example SMB lateral movement), because that traffic goes through the virtual switch and never passes through pfSense. For those scenarios the response is an alert plus manual isolation.
- No inline IPS. Suricata runs in IDS mode only.
- This is a lab and is not hardened for production. pfSense is managed only from the MGMT network.

## Architecture

![Infrastructure architecture](images/infrastructure-architecture.png)

The lab uses three networks:

| Zone | VMware network | Subnet | Purpose |
|---|---|---|---|
| WAN | VMnet8 (NAT) | 192.168.85.0/24 | Internet access; external attacker |
| LAN | VMnet2 | 192.168.217.0/24 | Victims; monitored (mirrored to Sensor) |
| MGMT | VMnet3 | 192.168.230.0/24 | Management, log shipping, API calls |

The machines are:

| Machine | Role | OS | IP | Software (version) |
|---|---|---|---|---|
| pfSense | Gateway, NAT, firewall, blocks IPs via API | pfSense CE 2.9.0 (FreeBSD) | WAN 192.168.85.87 · LAN 192.168.217.2 · MGMT 192.168.230.2 | pfSense-pkg-RESTAPI 2.11 |
| Sensor | Traffic capture and detection | Ubuntu 26.04.1 | MGMT 192.168.230.130 · sniff NIC on LAN (no IP) | Zeek 9.0.1 (LTS), Suricata 8.0.8, Filebeat 9.5.6 |
| ELK | Storage, alerting, automated response, case tracking | Ubuntu 26.04.1 | MGMT 192.168.230.131 | Elasticsearch 9.5.6, Kibana 9.5.6 |
| Kali WAN (`WAN-Attacker`) | External attacker | Kali Linux | VMnet8 (192.168.85.0/24) | Kali Linux |
| Kali LAN (`LAN-Attacker`) | Internal attacker | Kali Linux | 192.168.217.132 (lab address) | Kali Linux |
| Ubuntu victim | DVWA, SSH, FTP (port-forwarded from WAN) | Ubuntu 26.04.1 | 192.168.217.129 | Apache 2.4.66, PHP 8.5.4, MariaDB 11.8.6, vsftpd 3.0.5, DVWA |
| Windows victim | SMB share | Windows | 192.168.217.130 | *planned* |

Both Kali VMs are provisioned. The saved VMware configuration for `LAN-Attacker` currently shows a NAT adapter. Verify its VMnet2 attachment and guest IP before the SMB demo.

**Data flow.** Zeek and Suricata write JSON logs on Sensor. Filebeat ships them to Elasticsearch over HTTPS. Kibana raises alerts, and `ndr-response` applies the matching policy and records the outcome. `ndr-cases` delivers queued outcomes to Kibana independently, so a Kibana outage does not interrupt firewall response.

## Response validation

Both services are deployed on the ELK VM. All 47 tests passed on Windows and ELK. Live lab fixtures verified WAN source blocking, C2/DNS destination blocking, TTL-based release, and case creation for an internal alert. Replay of a stored alert produced one case with one attachment and one timeline entry. SMB lateral movement still awaits full lab validation.

```sh
python -B -m unittest discover -s response -p 'test_*.py'
```

