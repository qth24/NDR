# ELK: Elasticsearch + Kibana

Stores Zeek and Suricata events and raises alerts. It will also run the response script.

| | |
|---|---|
| OS | Ubuntu 26.04.1 LTS |
| IP | MGMT `ens37` 192.168.230.131/24, gateway pfSense 192.168.230.2 |
| Software | Elasticsearch 9.5.6, Kibana 9.5.6 (both `apt-mark hold`) |
| Ports | 9200 (ES, HTTPS), 5601 (Kibana, HTTPS), 22 |

## Files

| File | Installed at | Notes |
|---|---|---|
| `netplan/01-ndr.yaml` | `/etc/netplan/` | NICs matched by MAC. The `ens33` stanza is the temporary NAT NIC (removed in P5) |
| `elasticsearch/elasticsearch.yml` | `/etc/elasticsearch/` | Single node, TLS + auth on, listens on MGMT and localhost |
| `elasticsearch/jvm.options.d/heap.options` | `/etc/elasticsearch/jvm.options.d/` | Heap 4 GB (VM has 12 GB) |
| `kibana/kibana.yml` | `/etc/kibana/` | HTTPS on MGMT. Service token is **redacted**; encryption keys live in `kibana.keystore` |
| `security/roles.json`, `security/users.json` | ES security API | Service roles/users (no passwords) |
| `ilm/ndr-filebeat-policy.json` | ES ILM API | Lifecycle policy for `filebeat-*` |
| `ufw-status.txt` | `ufw status verbose` | Host firewall |

## Roles

| Role / user | Purpose | Access |
|---|---|---|
| `filebeat_writer` | Filebeat on Sensor | write `filebeat-*`, manage pipelines/templates/ILM |
| `analyst` | People using Kibana | read-only: `filebeat-*`, `.alerts-security.*`, `logs-*` |
| `response_reader` | Response script (later) | read `.alerts-security.*`, `filebeat-*` |

## Index lifecycle (`ndr-filebeat`)

Hot (rollover) → warm after 30 days → cold after 90 days → delete after 365 days.

## Rebuild

```sh
sudo cp elasticsearch/elasticsearch.yml /etc/elasticsearch/
sudo cp elasticsearch/jvm.options.d/heap.options /etc/elasticsearch/jvm.options.d/
sudo cp kibana/kibana.yml /etc/kibana/   # then re-enroll Kibana to get a new service token
# roles / ILM: PUT the JSON bodies to _security/role/<name> and _ilm/policy/ndr-filebeat
```

Secrets (`elastic`, service users, Kibana keys, pfSense API key) are kept in `/root/.ndr-secrets` on ELK and are **not** in this repo.
