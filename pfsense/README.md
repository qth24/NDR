# pfSense: gateway, firewall, automated blocking

| | |
|---|---|
| Version | pfSense CE 2.9.0-RELEASE · pfSense-pkg-RESTAPI 2.11 |
| Interfaces | WAN `em0` 192.168.85.87/24 (gw 192.168.85.2) · LAN `em1` 192.168.217.2/24 · MGMT (`opt1`) `em2` 192.168.230.2/24 |
| Management | GUI, SSH and REST API from MGMT only. TLS cert signed by the internal "NDR Lab CA" (SAN `pfsense.lab`, `192.168.230.2`) |

WAN does **not** block RFC1918 sources, so the Kali WAN machine in 192.168.85.0/24 can reach the WAN address. Bogons are still blocked.

## Firewall rules (top to bottom)

| If | Action | Source → Destination | Log | Purpose |
|---|---|---|---|---|
| WAN | block | `blocked_ips` → any | ✓ | Automated response |
| WAN | pass | any → 192.168.217.129 TCP 22 / 21 / 80 | | Created by the port forwards |
| LAN | block | `blocked_ips` → any | ✓ | Automated response |
| LAN | block | LAN net → MGMT net | ✓ | Victims cannot reach management |
| LAN | pass | LAN net → any (IPv4, IPv6) | | Default |
| MGMT | pass | MGMT net → any | | Admin network |

- **Alias** `blocked_ips`: type host, initially empty. The response script adds attacker IPs here.
- **Port forwards (WAN address → Ubuntu victim):** TCP 22, 21, 80 → 192.168.217.129.
- **Outbound NAT:** automatic (LAN and MGMT to WAN).

> pfSense only sees traffic that crosses it. LAN ↔ LAN attacks (e.g. SMB lateral movement) cannot be blocked here.

## Files

| File | Notes |
|---|---|
| `export/*.json` | Read-only REST API export: version, interfaces, gateways, aliases, rules, port forwards, outbound NAT mode, REST API settings |
| `scripts/ndr-pfsense-p4.py` | Creates `blocked_ips` and puts the block rules in the correct order (`PUT /api/v2/firewall/rules`) |
| `scripts/ndr-pfsense-p7.py` | Creates the 3 port forwards + associated rules (idempotent) |

Both scripts run on ELK as root. They read `PFSENSE_API_URL`, `PFSENSE_API_KEY` and `PFSENSE_CA_FILE` from `/root/.ndr-secrets`, authenticate with the `x-api-key` header and verify TLS with the pinned CA.

```sh
# example: read the blocked_ips alias (run on ELK with the variables from /root/.ndr-secrets)
curl --cacert "$PFSENSE_CA_FILE" -H "x-api-key: $PFSENSE_API_KEY" "$PFSENSE_API_URL/api/v2/firewall/alias?id=0"
```

The full `config.xml` is **not** exported because it contains password hashes, the API key and private keys.
