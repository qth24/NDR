# Sensor: Zeek + Suricata + Filebeat

Passive sensor. It receives a copy of all LAN traffic (VMnet2, promiscuous mode) and is **not** inline.

| | |
|---|---|
| OS | Ubuntu 26.04.1 LTS |
| NICs | `ens38` MGMT 192.168.230.130/24 · `ens37` SNIFF on VMnet2 (no IP, promiscuous) |
| Software | Zeek 9.0.1 (`zeek-lts`, `/opt/zeek`), Suricata 8.0.8 (OISF PPA, ET Open rules), Filebeat 9.5.6 |

```
VMnet2 (LAN) ──► ens37 ──► Zeek (af_packet)  ──► /opt/zeek/logs/current/*.log (JSON) ─┐
                      └──► Suricata (af-packet) ─► /var/log/suricata/eve.json ─────────┴► Filebeat ──HTTPS──► ELK :9200
```

## Files

| File | Installed at | Notes |
|---|---|---|
| `netplan/01-ndr.yaml` | `/etc/netplan/` | SNIFF NIC has no IP and no IPv6 link-local. The `ens33` stanza is the temporary NAT NIC (removed in P5) |
| `systemd/sniff-ens37.service` | `/etc/systemd/system/` | At boot: put `ens37` in promiscuous mode and disable GRO/LRO/TSO/GSO |
| `zeek/etc/node.cfg` | `/opt/zeek/etc/` | Standalone, `af_packet::ens37` |
| `zeek/etc/networks.cfg` | `/opt/zeek/etc/` | Local networks: LAN, MGMT |
| `zeek/etc/zeekctl.cfg` | `/opt/zeek/etc/` | Default, hourly log rotation |
| `zeek/site/local.zeek` | `/opt/zeek/share/zeek/site/` | JSON logs, packages, SSH brute-force, Intel framework, Community ID |
| `zeek/site/intel.dat` | `/opt/zeek/share/zeek/site/` | Empty Intel file (header only), IOCs added later |
| `zeek/zkg-packages.txt` | `zkg list` | Installed packages (JA3) |
| `zeek/crontab.txt` | root crontab | `zeekctl cron` every 5 minutes |
| `suricata/suricata.yaml.patch` | `/etc/suricata/suricata.yaml` | Only 3 changes vs. package default: `HOME_NET`, `community-id: true`, interface `ens37` |
| `filebeat/filebeat.yml` | `/etc/filebeat/` | Output to ES with TLS verification; password from Filebeat keystore (`${ES_PWD}`) |
| `filebeat/modules.d/*.yml` | `/etc/filebeat/modules.d/` | Zeek filesets (conn, dns, http, ssl, files, smb_*, dce_rpc, ssh, ftp, notice, intel) and Suricata `eve` |
| `tools/mkpcap.py` | — | Scapy script that generated the replay test pcap (DNS, HTTP, SYN scan) |

## Rebuild (key commands)

```sh
sudo patch /etc/suricata/suricata.yaml < suricata/suricata.yaml.patch
sudo systemctl enable --now sniff-ens37.service
sudo /opt/zeek/bin/zeekctl deploy
sudo filebeat keystore add ES_PWD     # filebeat_writer password
sudo filebeat setup --pipelines --modules zeek,suricata --force-enable-module-filesets
```
