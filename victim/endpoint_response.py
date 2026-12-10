#!/usr/bin/env python3
"""Execute and journal case-linked response actions on Ubuntu Victim."""
import argparse
import datetime as dt
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import select
import signal
import socket
import stat
import subprocess
import sys
import time
import uuid


STATE = Path("/var/lib/ndr-endpoint")
SAMPLES = STATE / "samples"
NIC = "lan0"
MAC = "00:0c:29:42:cb:d6"
MANAGEMENT = "192.168.230.131"
LAN = ipaddress.ip_network("192.168.217.0/24")
AUTO_PEER = "192.168.217.132"
AUTO_TTL = 120
IDENTITY = Path("/etc/ndr/endpoint.json")
ASSET_ID = "victim"
HOSTNAME = "victim"
OWN_IP = "192.168.217.129"


def configure():
    global ASSET_ID, HOSTNAME, NIC, MAC, MANAGEMENT, OWN_IP, AUTO_PEER
    if not IDENTITY.exists():
        return
    info = IDENTITY.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError("Endpoint configuration must be a root-owned, protected file")
    config = json.loads(IDENTITY.read_text(encoding="utf-8"))
    ASSET_ID, HOSTNAME, NIC, MAC = (config[key] for key in ("asset_id", "hostname", "interface", "mac"))
    MANAGEMENT = str(ipaddress.IPv4Address(config["management_ip"]))
    OWN_IP = str(ipaddress.IPv4Address(config["observed_ip"]))
    AUTO_PEER = str(ipaddress.IPv4Address(config["auto_peer"])) if config.get("auto_peer") else None
    if not NIC or len(NIC) > 15 or any(not (c.isascii() and (c.isalnum() or c in "_.-")) for c in NIC):
        raise ValueError("Invalid interface in endpoint configuration")
ACTIONS = ("Isolate", "Release", "StopProcess", "QuarantineFile", "RestoreFile",
           "BlockPeerIP", "UnblockPeerIP")
REVERSE = {"Release": "Isolate", "RestoreFile": "QuarantineFile", "UnblockPeerIP": "BlockPeerIP"}


def prepare():
    if os.geteuid() != 0:
        raise ValueError("Run as root on a registered lab endpoint")
    configure()
    if (socket.gethostname() != HOSTNAME
            or Path(f"/sys/class/net/{NIC}/address").read_text().strip() != MAC):
        raise ValueError("Configured hostname or interface MAC does not match this lab endpoint")
    for directory in (STATE, SAMPLES):
        directory.mkdir(mode=0o700, exist_ok=True)
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise ValueError(f"{directory} must be a root-only directory")


def save(report):
    path = STATE / (report["action_id"] + ".json")
    temporary = path.with_suffix(".tmp")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    temporary.replace(path)
    directory = os.open(STATE, os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def sample(path, missing=False):
    if not path:
        raise ValueError("Specify a file inside the endpoint sample directory")
    path = Path(os.path.abspath(path))
    if path.parent != SAMPLES:
        raise ValueError(f"Target must be a direct file in {SAMPLES}")
    if not missing or os.path.lexists(path):
        check_regular(path)
    return path


def check_regular(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("Target must be a regular file with one hard link")


def check_hash(path, expected):
    check_regular(path)
    with path.open("rb") as handle:
        digest = hashlib.file_digest(handle, "sha256").hexdigest()
    if digest != expected:
        raise ValueError("The file SHA-256 does not match the selected target")


def process_ticks(pid):
    return int(Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19])


def peer(value):
    address = ipaddress.IPv4Address(value)
    if (address not in LAN or address in {LAN.network_address, LAN.broadcast_address}
            or str(address) in {"192.168.217.2", OWN_IP}):
        raise ValueError("Select a VMnet2 peer other than the gateway and victim")
    return str(address)


def nft(*args, batch=None):
    return subprocess.run(["/usr/sbin/nft", *args], input=batch, text=True,
                          capture_output=True, check=True, timeout=10).stdout


def tables():
    return {item["table"]["name"] for item in json.loads(nft("-j", "list", "tables"))["nftables"]
            if "table" in item and item["table"]["family"] == "inet"}


def table_for(action, action_id):
    prefix = "ndr_q_" if action == "Isolate" else "ndr_b_"
    return prefix + uuid.UUID(action_id).hex


def install_filter(action, action_id, target):
    name = table_for(action, action_id)
    if action == "Isolate":
        ingress = f'iifname "{NIC}" ip saddr {MANAGEMENT} tcp dport 22 accept; iifname "{NIC}" drop;'
        egress = f'oifname "{NIC}" ip daddr {MANAGEMENT} tcp sport 22 accept; oifname "{NIC}" drop;'
    else:
        ingress = f'iifname "{NIC}" ip saddr {target} drop;'
        egress = f'oifname "{NIC}" ip daddr {target} drop;'
    nft("-f", "-", batch=f"""table inet {name} {{
        chain inbound {{ type filter hook input priority -10; policy accept; {ingress} }}
        chain outbound {{ type filter hook output priority -10; policy accept; {egress} }}
    }}""")
    rules = json.loads(nft("-j", "list", "table", "inet", name))["nftables"]
    if sum("rule" in item for item in rules) != (4 if action == "Isolate" else 2):
        raise ValueError("The live nftables rules could not be verified")


def release_filter(action, action_id):
    name = table_for(action, action_id)
    if name in tables():
        nft("delete", "table", "inet", name)
    if name in tables():
        raise ValueError("The nftables table is still active")


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def arm_release(args, action, action_id=None):
    command = ["/usr/bin/systemd-run", "--quiet", "--unit=ndr-release-" + args.action_id.hex,
               f"--on-active={args.ttl}s", "--timer-property=AccuracySec=1s",
               sys.executable, "-I", str(Path(__file__).resolve()), action,
               "--case-id", str(args.case_id), "--prior-action-id", str(args.action_id), "--apply"]
    if action_id:
        command.extend(["--action-id", str(action_id)])
    subprocess.run(command, check=True, timeout=10)


def run(args):
    report = {
        "case_id": str(args.case_id), "action_id": str(args.action_id), "action": args.action,
        "endpoint": ASSET_ID, "operator": os.environ.get("SUDO_USER", "root"),
        "status": "preview", "timestamp": now(),
    }
    action = args.action
    prior = None
    if action in REVERSE:
        if args.prior_action_id is None:
            raise ValueError("A prior action ID is required")
        prior = json.loads((STATE / f"{args.prior_action_id}.json").read_text(encoding="utf-8"))
        if (prior["case_id"] != report["case_id"] or prior["action"] != REVERSE[action]
                or prior["action_id"] != str(args.prior_action_id) or prior["endpoint"] != ASSET_ID):
            raise ValueError("Prior action does not belong to this case and endpoint")
        report.update(target=prior["target"], prior_action_id=prior["action_id"])

    if action == "Isolate":
        report.update(target=NIC, detail=f"ELK SSH preserved; release scheduled after {args.ttl} seconds")
    elif action == "BlockPeerIP":
        report["target"] = peer(args.peer_ip)
        if getattr(args, "auto_block", False):
            report["detail"] = f"Automatic NDR policy; release scheduled after {args.ttl} seconds"
    elif action in {"QuarantineFile", "StopProcess"}:
        target = sample(args.file)
        check_hash(target, args.sha256)
        report.update(target=str(target), sha256=args.sha256)
        if action == "StopProcess":
            if args.pid <= 1 or args.start_ticks <= 0:
                raise ValueError("Specify the PID and /proc start ticks")
            report["detail"] = f"PID {args.pid}, start ticks {args.start_ticks}"
    elif action == "RestoreFile":
        report["sha256"] = prior["sha256"]

    pidfd = None
    try:
        if action == "StopProcess":
            pidfd = os.pidfd_open(args.pid)
            exe = Path(f"/proc/{args.pid}/exe")
            if (os.readlink(exe) != str(target) or not exe.samefile(target)
                    or process_ticks(args.pid) != args.start_ticks):
                raise ValueError("The PID, executable and start time do not match")
        if not args.apply:
            return report
        if (STATE / (report["action_id"] + ".json")).exists():
            raise ValueError("The action ID is already recorded")
        report["status"] = "pending"
        save(report)
        try:
            if action == "Isolate":
                # Arm recovery before applying the firewall transaction.
                arm_release(args, "Release", uuid.uuid5(args.action_id, "release")
                            if getattr(args, "automatic", False) else None)
                install_filter(action, report["action_id"], NIC)
            elif action == "BlockPeerIP":
                if getattr(args, "auto_block", False):
                    arm_release(args, "UnblockPeerIP", uuid.uuid5(args.action_id, "release"))
                install_filter(action, report["action_id"], report["target"])
            elif action in {"Release", "UnblockPeerIP"}:
                release_filter(prior["action"], prior["action_id"])
                if action == "Release":
                    report["detail"] = ("Isolation remains active under another action"
                                        if any(table.startswith("ndr_q_") for table in tables())
                                        else "No NDR isolation rules remain on this endpoint")
                    unit = "ndr-release-" + uuid.UUID(prior["action_id"]).hex
                    subprocess.run(["/usr/bin/systemctl", "stop", unit + ".timer"],
                                   capture_output=True, timeout=8)
            elif action == "StopProcess":
                signal.pidfd_send_signal(pidfd, signal.SIGKILL)
                poll = select.poll()
                poll.register(pidfd, select.POLLIN)
                if not poll.poll(5000):
                    raise ValueError("Process termination is unverified")
            elif action == "QuarantineFile":
                held = STATE / (report["action_id"] + ".quarantine")
                if os.path.lexists(held):
                    raise ValueError("The quarantine slot already exists")
                target.rename(held)
                check_hash(held, report["sha256"])
            elif action == "RestoreFile":
                target = sample(prior["target"], missing=True)
                held = STATE / (prior["action_id"] + ".quarantine")
                if held.exists():
                    check_hash(held, prior["sha256"])
                    if os.path.lexists(target):
                        raise ValueError("Restore destination is occupied")
                    held.rename(target)
                check_hash(target, prior["sha256"])
            report["status"] = "verified"
        except Exception as exc:
            report.update(status="failed", detail=str(exc))
            raise
        finally:
            report["timestamp"] = now()
            save(report)
        return report
    finally:
        if pidfd is not None:
            os.close(pidfd)


def remote():
    # The forced SSH command only permits two timed network actions on this VM.
    request = json.loads(sys.stdin.buffer.read(4097))
    case_id = uuid.UUID(request["case_id"])
    action_id = uuid.UUID(request["action_id"])
    action = request["action"]
    allow = {("Isolate", NIC)}
    if AUTO_PEER is not None:
        allow.add(("BlockPeerIP", AUTO_PEER))
    if ((action, request["target"]) not in allow or request["operation"] not in {"start", "status"}
            or type(request.get("ttl", AUTO_TTL)) is not int or not 30 <= request.get("ttl", AUTO_TTL) <= 600):
        raise ValueError("Action is outside the automatic policy")
    release = "UnblockPeerIP" if action == "BlockPeerIP" else "Release"
    with (STATE / "endpoint.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        journal = STATE / f"{action_id}.json"
        if not journal.exists() and request["operation"] == "start":
            if not 0 < request["deadline"] - time.time() <= 180:
                return {"reports": []}
            args = argparse.Namespace(action=action, action_id=action_id, case_id=case_id,
                                      peer_ip=AUTO_PEER, apply=True, ttl=min(request.get("ttl", AUTO_TTL), AUTO_TTL),
                                      auto_block=True, automatic=True)
            try:
                run(args)
            except (ValueError, OSError, subprocess.SubprocessError):
                if not journal.exists():
                    raise
        reports = []
        for report_id in (action_id, uuid.uuid5(action_id, "release")):
            path = STATE / f"{report_id}.json"
            if path.exists():
                report = json.loads(path.read_text(encoding="utf-8"))
                if (report["case_id"] != str(case_id) or report["target"] != request["target"]
                        or report["action"] != (action if report_id == action_id else release)):
                    raise ValueError("Report does not match the automatic policy")
                if report["status"] in {"verified", "failed"}:
                    reports.append(report)
        return {"reports": reports}


def main():
    if sys.argv[1:] == ["--ndr-remote"]:
        prepare()
        print(json.dumps(remote()))
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=ACTIONS)
    parser.add_argument("--case-id", type=uuid.UUID, required=True)
    parser.add_argument("--action-id", type=uuid.UUID, default=uuid.uuid4())
    parser.add_argument("--prior-action-id", type=uuid.UUID)
    parser.add_argument("--file")
    parser.add_argument("--sha256", type=str.lower)
    parser.add_argument("--pid", type=int, default=0)
    parser.add_argument("--start-ticks", type=int, default=0)
    parser.add_argument("--peer-ip")
    parser.add_argument("--ttl", type=int, choices=range(30, 601), default=120, metavar="30-600")
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    try:
        prepare()
        with (STATE / "endpoint.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            print(json.dumps(run(args), indent=2))
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        diagnostic = getattr(exc, "stderr", None) or str(exc)
        parser.exit(1, f"Action {args.action_id}: {diagnostic.strip()}\n")


if __name__ == "__main__":
    main()
