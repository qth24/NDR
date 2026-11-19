# NDR Lab with Zeek, Suricata and ELK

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
- Automated response: a script on ELK calls the pfSense REST API to add the attacker IP to the `blocked_ips` alias and sends an email.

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
| ELK | Storage, alerting, response script | Ubuntu 26.04.1 | MGMT 192.168.230.131 | Elasticsearch 9.5.6, Kibana 9.5.6 |
| Kali WAN | External attacker | Kali Linux | 192.168.85.128 | *planned* |
| Kali LAN | Internal attacker | Kali Linux | 192.168.217.132 | *planned* |
| Ubuntu victim | DVWA, SSH, FTP (port-forwarded from WAN) | Ubuntu 26.04.1 | 192.168.217.129 | Apache 2.4.66, PHP 8.5.4, MariaDB 11.8.6, vsftpd 3.0.5, DVWA |
| Windows victim | SMB share | Windows | 192.168.217.130 | *planned* |

**Data flow:** Zeek and Suricata write JSON logs on Sensor. Filebeat (`zeek` and `suricata` modules) ships them to Elasticsearch over HTTPS. Kibana Security raises alerts. The response script then calls the pfSense REST API, and the `blocked_ips` rule drops the attacker's traffic.

