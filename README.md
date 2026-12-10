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
- Traffic between peers on VMnet2 uses the virtual switch directly. The lab handles those cases with endpoint controls. The Ubuntu LAN scan policy is automatic, while Windows SMB containment uses the operator workflow.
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
| Kali WAN (`WAN-Attacker`) | External attacker | Kali Linux | VMnet8 DHCP (observed `192.168.85.136/24`) | Kali Linux |
| Kali LAN (`LAN-Attacker`) | Internal attacker | Kali Linux | 192.168.217.132/24 (VMnet2), gateway 192.168.217.2 | Kali Linux |
| Ubuntu victim | DVWA, SSH, FTP (port-forwarded from WAN) | Ubuntu 26.04.1 | 192.168.217.129 | Apache 2.4.66, PHP 8.5.4, MariaDB 11.8.6, vsftpd 3.0.5, DVWA |
| Windows victim (`WindowsSandbox`) | Read-only SMB test share | Windows 11 | 192.168.217.130 (VMnet2) | Windows file sharing |

Both Kali VMs are provisioned. Kali WAN uses DHCP on VMnet8. Kali LAN uses the static `NDR LAN VMnet2` NetworkManager profile. VMnet2 is shared by the LAN guests and the passive Sensor adapter. The host uses VMnet3 for management access.

**Data flow.** Zeek and Suricata write JSON logs on Sensor. Filebeat ships them to Elasticsearch over HTTPS. Kibana raises alerts, and `ndr-response` applies the matching policy and records the outcome. `ndr-cases` delivers queued outcomes to Kibana independently, so a Kibana outage does not interrupt firewall response.

## Response validation

Both services run on ELK. Lab fixtures verified WAN source blocking, C2/DNS destination blocking, TTL-based release, and case creation for an internal alert. The endpoint workflow uses an asset inventory and a durable local queue. See the [Ubuntu response workflow](victim/README.md#alert-triggered-actions) for onboarding and operation. SMB lateral movement still awaits full lab validation.

For the SMB baseline, Ubuntu Victim read `ndr-test.txt` from `\\192.168.217.130\NDR-SMB` over SMB 3.1.1. Windows denied write access. Zeek recorded the share mapping and file open, and both events reached Elasticsearch. The Windows setup is in [setup-smb.ps1](victim/windows/setup-smb.ps1).

```sh
python -B -m unittest discover -s response -p 'test_*.py'
```

## WindowsSandbox endpoint response

WindowsSandbox participates in the same automatic C2 playbook as Ubuntu. The [Windows adapter](victim/windows/windows-response-adapter.ps1) uses scoped Windows Firewall rules and a local Task Scheduler release. The controller's IPv4 address stays reachable, and the endpoint SSH listener accepts only the dedicated response account from ELK. See [installation and validation](victim/README.md#windows-automatic-response).

[invoke-endpoint-response.ps1](victim/windows/invoke-endpoint-response.ps1) runs in elevated Windows PowerShell on WindowsSandbox. It isolates and reconnects the VMnet2 adapter, stops an identified process, quarantines and restores a sample file, or blocks and unblocks a VMnet2 peer in both directions through Windows Firewall. Use the VMware console or VMware Tools for recovery during isolation.

Copy test files into `%ProgramData%\NDR-ResponseSamples` as an administrator and keep that folder writable only by administrators and SYSTEM. Quarantine requires the expected SHA-256. Process termination also requires the PID, executable path and UTC start time in ticks. Each action takes an existing Kibana case UUID for correlation. Omit `-Apply` to preview. Set `-ActionId` before changing network or file state so the same ID is available for recovery if the command fails partway.

```powershell
$case = '<existing Kibana case UUID>'
$tool = Join-Path $env:ProgramData 'NDR-EndpointResponse\invoke-endpoint-response.ps1'
$blockId = [guid]::NewGuid()
& $tool -Action BlockPeerIP -CaseId $case -PeerIP 192.168.217.129
& $tool -Action BlockPeerIP -CaseId $case -PeerIP 192.168.217.129 -ActionId $blockId -Apply
& $tool -Action UnblockPeerIP -CaseId $case -PriorActionId $blockId -Apply
```

Applied actions write JSON journals under `%ProgramData%\NDR-EndpointResponse`. Transfer the selected journal through VMware Tools to a path on ELK that is writable only by the operator, then run the import using the Cases credentials.

```sh
sudo systemd-run --wait --pipe --collect \
  -p LoadCredential=kibana-api-key:/root/ndr-cases-api-key \
  -p LoadCredential=kibana-ca:/etc/ndr/kibana-ui-ca.crt \
  /usr/bin/python3 -B /opt/ndr/cases_worker.py --endpoint-result /path/to/action.json
```

Re-importing the same action ID reuses its existing note. Endpoint operations and report imports are operator-triggered.

## Ubuntu Victim endpoint response

Ubuntu Victim supports isolation with timed recovery, peer IP blocking, stopping a selected process, and file quarantine and restoration. The same Kibana Cases worker accepts journals from both endpoints. See the [Ubuntu Victim runbook](victim/README.md#endpoint-response).

The lab can automatically block the Kali LAN peer after an internal port scan alert and isolate Ubuntu Victim after confirmed firewall containment for its C2 beaconing alert. Ubuntu releases both actions after two minutes, and the worker records containment and release in Kibana Cases. See the [automatic response policy](victim/README.md#alert-triggered-actions).

