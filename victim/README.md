# Ubuntu victim: DVWA, SSH, FTP

Intentionally vulnerable target for the demo scenarios. It is reachable from WAN through pfSense port forwards.

| | |
|---|---|
| OS | Ubuntu 26.04.1 LTS, hostname `victim` |
| NIC | `lan0` (VMnet2, MAC 00:0c:29:42:cb:d6) 192.168.217.129/24, gateway/DNS pfSense 192.168.217.2 |
| Software | OpenSSH 10.2p1 · vsftpd 3.0.5 · Apache 2.4.66 · PHP 8.5.4 · MariaDB 11.8.6 · DVWA (`digininja/DVWA` master, commit `502ac15`) |

| Port | Service | Reachable from |
|---|---|---|
| 22 | SSH (password auth on, root login off) | LAN, MGMT, WAN via 192.168.85.87:22 |
| 21 | FTP (passive 40000-40010, chroot) | LAN, MGMT, WAN via 192.168.85.87:21 (control channel only) |
| 80 | Apache + DVWA (`/dvwa/`) | LAN, MGMT, WAN via 192.168.85.87:80 |
| 3306 | MariaDB | localhost only |

## Accounts

| Account | Purpose | Note |
|---|---|---|
| `ubuntu` | Admin (sudo), SSH key login | Strong random password, stored on the VM only |
| `labuser` / `letmein` | Brute-force target (SSH, FTP) | **Weak on purpose**, no sudo |
| DVWA `admin` / `password` | Web attacks | DVWA default, security level `low` |
| DB `dvwa@localhost` | DVWA database | Random password, rights on `dvwa.*` only |

No ufw, fail2ban or CrowdSec. Endpoint response adds scoped nftables rules only when an operator applies an action.

## Files

| File | Installed at | Notes |
|---|---|---|
| `netplan/01-ndr-lan.yaml` | `/etc/netplan/` | Static IP, NIC matched by MAC and renamed `lan0` |
| `ssh/sshd_config.d/10-ndr-lab.conf` | `/etc/ssh/sshd_config.d/` | `PasswordAuthentication yes`, `PermitRootLogin no` |
| `vsftpd/vsftpd.conf` | `/etc/vsftpd.conf` | Local users, chroot, full protocol log in `/var/log/vsftpd.log` |
| `php/php.ini.patch` | `/etc/php/8.5/apache2/php.ini` | `allow_url_include`, `display_errors`, `display_startup_errors` = On (per DVWA README) |
| `dvwa/config.inc.php` | `/var/www/html/dvwa/config/` | DB password **redacted**; default security `low` |
| `web/index.html` | `/var/www/html/` | Redirects `/` to `/dvwa/` |
| `endpoint_response.py` | `/opt/ndr/endpoint_response.py` | Case-linked containment and recovery |

> After **Create / Reset Database**, DVWA writes `config/config.inc.php.bak` (it contains the DB password) inside the web root. Move or delete it.

## Endpoint response

Run `/opt/ndr/endpoint_response.py` with sudo on Ubuntu Victim. Use a Kibana case UUID from the NDR investigation and omit `--apply` for preview. Set the action ID before any change you may need to reverse. An action writes its journal to `/var/lib/ndr-endpoint/<action-id>.json`.

| Action | Inputs and effect |
|---|---|
| `BlockPeerIP` / `UnblockPeerIP` | Block one IPv4 peer on VMnet2 in both directions with nftables. To undo it, use `--prior-action-id` with the same case. |
| `Isolate` / `Release` | Restrict traffic on `lan0` to SSH from ELK. A local systemd timer releases isolation after 120 seconds by default, with `--ttl` accepting 30–600. Use `Release --prior-action-id <id>` for early recovery. |
| `QuarantineFile` / `RestoreFile` | Provide `--file` and `--sha256` for a file staged by root in `/var/lib/ndr-endpoint/samples/`. Restore uses `--prior-action-id` and checks the hash before moving the file back. |
| `StopProcess` | Same file inputs plus `--pid` and `--start-ticks` from field 22 of `/proc/<pid>/stat`. The command rechecks the process and uses its pidfd to signal that exact instance. |

```sh
case_id='<Kibana case UUID>'
action_id="$(cat /proc/sys/kernel/random/uuid)"
sudo /opt/ndr/endpoint_response.py Isolate --case-id "$case_id" --action-id "$action_id"
sudo /opt/ndr/endpoint_response.py Isolate --case-id "$case_id" --action-id "$action_id" --ttl 120 --apply
sudo /opt/ndr/endpoint_response.py Release --case-id "$case_id" --prior-action-id "$action_id" --apply
```

For a completed action, run the following from the workstation with the `victim` and `elk` SSH aliases. Use the relevant UUID for the original, manual recovery or timer recovery action. Repeated imports of the same action produce one case note.

```sh
ssh victim "sudo -n cat /var/lib/ndr-endpoint/$action_id.json" |
  ssh elk 'sudo -n systemd-run --wait --pipe --collect \
    -p LoadCredential=kibana-api-key:/root/ndr-cases-api-key \
    -p LoadCredential=kibana-ca:/etc/ndr/kibana-ui-ca.crt \
    /usr/bin/python3 -B /opt/ndr/cases_worker.py --endpoint-result /dev/stdin'
```

### Alert-triggered actions

When `NDR_AUTO_ENDPOINT=1` is set for `ndr-cases` on ELK, the lab policy automatically:

- Blocks Kali LAN `192.168.217.132` on Ubuntu Victim for two minutes when the internal port scan rule alerts on that source. The Zeek rule counts ports by source across the LAN, so this action protects Ubuntu even if the alert contains no target IP.
- Isolates Ubuntu Victim for two minutes after a high-severity C2 beaconing alert identifies it as the source and the external destination block has been verified on pfSense. SSH from ELK remains available.

The worker stores the committed response event and the playbook decision in `/var/lib/ndr-cases/workflow.db` before updating `ack.json`. Endpoint dispatch and case publication can progress independently. The worker pins the host key and calls a restricted SSH command. The endpoint arms its own release timer before changing nftables. Each action owns a separate table, so releasing one case leaves any other active isolation in place. The worker checks the endpoint journal and publishes verified results to Cases when Kibana is available. It starts actions only for alerts less than three minutes old.

Install [response-policy.toml](../response/response-policy.toml) at `/etc/ndr/response-policy.toml` on ELK and use the [systemd drop-in](../response/ndr-cases-auto-endpoint.conf). Finish pending actions under the old worker before switching. The old `endpoint-queue.json` must be empty. Back up the worker, policy, `workflow.db` and `ack.json` together after stopping `ndr-cases`. Once the new worker advances `ack.json`, the SQLite database holds any acknowledged events still waiting for Kibana. Drain those records before rolling back to the previous worker.

To add a Linux endpoint, install the same script at `/opt/ndr/endpoint_response.py`. Register its asset ID, observed IP, SSH address, user, interface and allowed actions in the ELK inventory. On the endpoint, create root-owned `/etc/ndr/endpoint.json`, mode `0600`, with these values for that host.

```json
{
  "asset_id": "victim-2",
  "hostname": "victim-2",
  "interface": "ens33",
  "mac": "00:0c:29:12:34:56",
  "management_ip": "192.168.230.131",
  "observed_ip": "192.168.217.133"
}
```

The example MAC and address are placeholders. Add the verified host key to `/root/ndr-endpoint-hosts` on ELK. On the new host, authorize the controller's dedicated public key using `restrict`, `from="192.168.230.131"`, and the forced command `/usr/bin/sudo -n /usr/bin/python3 -I /opt/ndr/endpoint_response.py --ndr-remote`. Limit sudo to that command. To permit the timed peer action, also set `auto_peer` in the endpoint configuration and enable `BlockPeerIP` for its inventory entry. Restart the worker after editing the inventory.

Use `NDR_AUTO_ENDPOINT=plan` to record new decisions without dispatch. Use `NDR_AUTO_ENDPOINT=0` to pause new dispatch while allowing result publication from a previously initialized workflow. Local timers keep running in both modes. Use `journalctl -u ndr-cases` to inspect case delivery and endpoint retries.

Other endpoint actions still use the manual workflow above. The nftables tables and recovery timers are runtime state and are cleared by a reboot. The journals persist on disk.

### Windows automatic response

The `sandbox` entry in [response-policy.toml](../response/response-policy.toml) uses the same C2 playbook. Run [the Windows installer](windows/install-windows-response-adapter.ps1) elevated on WindowsSandbox, alongside [the adapter](windows/windows-response-adapter.ps1), with `-ControllerPublicKey` pointing to the ELK response SSH public key. OpenSSH Server can be installed as a Windows capability. On a disconnected VM, `-OpenSshMsi` accepts a valid Microsoft-signed offline OpenSSH installer. Pin the ED25519 host key printed by the installer on ELK before enabling the inventory entry.

The installer restricts inbound TCP 22 to `192.168.230.131` and forces the `ndr-response` account to run the adapter. The adapter accepts an isolation request or a status query. It hands off firewall changes to a SYSTEM task on Windows so an SSH timeout leaves the local action running. Rules block inbound and outbound traffic on the lab interface for IPv4 peers other than ELK and for IPv6 peers. The IPv4 exception trusts the specified management address. A separate SYSTEM task removes the rules belonging to its action after 120 seconds. Journals and release tasks survive an ELK or Kibana outage, and the lab adapter stays connected.

For a live check, open a fresh TCP connection to the SMB share from Ubuntu before, during and after isolation. During isolation, open a new restricted SSH session from ELK and query the action status. Compare the Windows release report timestamp with the stored deadline, then check that no `NDR-WinIsolation-*` rule or `NDR-WinRelease-*` task remains for that action.

On 2026-12-10, a C2 response fixture drove a live WindowsSandbox run. TCP 445 from Ubuntu and TCP 80 from Windows to Ubuntu were blocked and restored. A fresh SSH status query from ELK succeeded during isolation. Windows verified local release 4.796 seconds after its 120-second deadline. Kibana case `8ef3cbda-0bac-460b-b627-6d510c5061c1` contains the decision and both endpoint results. The fixture represented the upstream pfSense response.
