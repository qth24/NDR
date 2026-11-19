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

No ufw, fail2ban or CrowdSec, so attacks are not blocked on the host and the NDR can see them.

## Files

| File | Installed at | Notes |
|---|---|---|
| `netplan/01-ndr-lan.yaml` | `/etc/netplan/` | Static IP, NIC matched by MAC and renamed `lan0` |
| `ssh/sshd_config.d/10-ndr-lab.conf` | `/etc/ssh/sshd_config.d/` | `PasswordAuthentication yes`, `PermitRootLogin no` |
| `vsftpd/vsftpd.conf` | `/etc/vsftpd.conf` | Local users, chroot, full protocol log in `/var/log/vsftpd.log` |
| `php/php.ini.patch` | `/etc/php/8.5/apache2/php.ini` | `allow_url_include`, `display_errors`, `display_startup_errors` = On (per DVWA README) |
| `dvwa/config.inc.php` | `/var/www/html/dvwa/config/` | DB password **redacted**; default security `low` |
| `web/index.html` | `/var/www/html/` | Redirects `/` to `/dvwa/` |

> After **Create / Reset Database**, DVWA writes `config/config.inc.php.bak` (it contains the DB password) inside the web root. Move or delete it.
