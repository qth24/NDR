#!/usr/bin/env python3
"""Deliver committed NDR response events to Elastic Security Cases."""
import argparse
from contextlib import contextmanager, closing
import datetime as dt
import hashlib
import json
import logging
import os
from pathlib import Path
import ipaddress
import re
import sqlite3
import ssl
import subprocess
import threading
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
import uuid

OWNER = "securitySolution"
log = logging.getLogger("ndr-cases")
ENDPOINT_ACTIONS = {"Isolate", "Release", "StopProcess", "QuarantineFile", "RestoreFile",
                    "BlockPeerIP", "UnblockPeerIP"}
LAB_ENDPOINTS = {"sandbox", "victim"}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class KibanaCases:
    def __init__(self, url, authorization, context):
        self.url = url.rstrip("/")
        if urllib.parse.urlsplit(self.url).scheme != "https":
            raise ValueError("Kibana URL must use HTTPS")
        self.headers = {"Authorization": authorization, "kbn-xsrf": "ndr-cases"}
        self.opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=context))

    def request(self, method, path, body=None, **query):
        url = self.url + path
        if query:
            url += "?" + urllib.parse.urlencode(query)
        headers = dict(self.headers)
        if body is not None:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(url, headers=headers, method=method,
                                         data=json.dumps(body).encode() if body is not None else None)
        with self.opener.open(request, timeout=10) as result:
            return json.load(result)

    def case_for(self, event):
        alert_id = event["alert_id"]
        tag = "ndr-alert-" + hashlib.sha256(alert_id.encode()).hexdigest()[:32]
        matches = self.request("GET", "/api/cases/_find", owner=OWNER, tags=tag, perPage=2)
        if matches["total"] > 1:
            raise ValueError("Multiple cases have the same NDR alert marker")
        if matches["cases"]:
            return matches["cases"][0], False

        severity = event.get("severity")
        if severity not in ("low", "medium", "high", "critical"):
            severity = "low"
        description = (f"Elastic Security alert ID `{alert_id}`\n\n"
                       "Response decisions and verified firewall results appear in the activity timeline.")
        return self.request("POST", "/api/cases", {
            "owner": OWNER, "title": ("[NDR] " + event["rule"])[:160], "description": description,
            "severity": severity, "tags": ["ndr", tag],
            "connector": {"id": "none", "name": "none", "type": ".none", "fields": None},
            "settings": {"syncAlerts": False},
        }), True

    def attach_alert(self, comments, event):
        index = event.get("alert_index")
        if not index:
            return
        alert_id = event["alert_id"]
        attached = self.request("GET", comments.removesuffix("/comments") + "/alerts")
        if any(match["id"] == alert_id and match["index"] == index for match in attached):
            return
        self.request("POST", comments, {
            "type": "alert", "owner": OWNER, "alertId": alert_id, "index": index,
            "rule": {"id": event.get("rule_id"), "name": event["rule"]},
        })

    def has_comment(self, comments, marker):
        page = 1
        while True:
            result = self.request("GET", comments + "/_find", page=page, perPage=100)
            if any(marker in item.get("comment", "") for item in result["comments"]):
                return True
            if page * 100 >= result["total"] or not result["comments"]:
                return False
            page += 1

    def deliver_endpoint_result(self, report, managed=False):
        case_id = str(uuid.UUID(report["case_id"]))
        action_id = str(uuid.UUID(report["action_id"]))
        if (report["action"] not in ENDPOINT_ACTIONS or report["status"] not in {"verified", "failed"}
                or (not managed and report["endpoint"].lower() not in LAB_ENDPOINTS)
                or parse_timestamp(report["timestamp"]) is None):
            raise ValueError("Expected a completed lab endpoint response report")
        marker = f"<!-- ndr-endpoint:{action_id} -->"
        comments = f"/api/cases/{case_id}/comments"
        if self.has_comment(comments, marker):
            return case_id

        fields = (("endpoint", "Endpoint"), ("playbook", "Playbook"), ("operator", "Local operator"), ("target", "Target"),
                  ("sha256", "SHA-256"), ("prior_action_id", "Prior action"), ("detail", "Result detail"))
        lines = [marker, "", f"**{report['action']} — {report['status']}** at {report['timestamp']}", ""]
        for key, label in fields:
            if report.get(key):
                value = str(report[key]).replace("`", "'").replace("\n", " ").replace("\r", " ")
                lines.append(f"- {label}: `{value[:500]}`")
        self.request("POST", comments, {"type": "user", "owner": OWNER, "comment": "\n".join(lines)})
        return case_id

    def deliver(self, stream, event):
        case, created = self.case_for(event)
        case_id = case["id"]
        comments = "/api/cases/" + urllib.parse.quote(case_id, safe="") + "/comments"
        marker = f"<!-- ndr-event:{stream}:{event['sequence']} -->"
        if not created and self.has_comment(comments, marker):
            return case_id, case.get("created_at")

        try:
            self.attach_alert(comments, event)
        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise
            # Alert retention may have removed the original document while the outbox was offline.
            event = {**event, "alert_attachment": "unavailable (HTTP 404)"}
        self.request("POST", comments, {"type": "user", "owner": OWNER,
                                       "comment": event_comment(marker, event)})
        return case_id, case.get("created_at")


def event_comment(marker, event):
    labels = {"alert_only": "Investigation only", "retrying": "Waiting for a verified response",
              "blocked": "Block verified on pfSense", "released": "Unblock verified on pfSense",
              "failed": "Response failed"}
    occurred = dt.datetime.fromtimestamp(event["timestamp"], dt.timezone.utc).isoformat()
    lines = [marker, "", f"**{labels[event['status']]}** at {occurred}", ""]
    fields = (("alert_id", "Alert ID"), ("alert_timestamp", "Alert time"), ("source_ip", "Source IP"),
              ("destination_ip", "Destination IP"), ("alias", "Firewall alias"), ("direction", "Direction"),
              ("reason", "Reason"), ("playbook_decision", "Playbook decision"), ("expires_at", "Block expires"), ("pf_state_cleanup", "pf state cleanup"),
              ("pf_states_killed", "pf states removed"), ("alert_attachment", "Alert attachment"))
    for key, label in fields:
        value = event.get(key)
        if value is not None:
            value = str(value).replace("`", "'").replace("\n", " ").replace("\r", " ")
            lines.append(f"- {label}: `{value}`")
    return "\n".join(lines)


def parse_timestamp(value):
    try:
        parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is not None:
            return parsed.timestamp()
    except (AttributeError, ValueError):
        pass
    return None


class ResponseWorkflow:
    """Persist event delivery and endpoint execution before acknowledging the producer."""

    def __init__(self, database, policy, credentials):
        self.database = database
        self.credentials = credentials
        with policy.open("rb") as handle:
            config = tomllib.load(handle)
        self.assets = config["assets"]
        self.playbooks = config["playbooks"]
        observed = set()
        for asset_id, asset in self.assets.items():
            address = str(ipaddress.IPv4Address(asset["observed_ip"]))
            ipaddress.IPv4Address(asset["ssh_host"])
            if (address in observed or not re.fullmatch(r"[a-z0-9][a-z0-9-]*", asset_id)
                    or not re.fullmatch(r"[a-z_][a-z0-9_-]*", asset["ssh_user"])
                    or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", asset["interface"])
                    or not 5 <= asset.get("ssh_timeout", 18) <= 45
                    or not set(asset["actions"]) <= {"Isolate", "BlockPeerIP"}):
                raise ValueError(f"Invalid or ambiguous inventory asset {asset_id}")
            observed.add(address)
        rules = set()
        for name, playbook in self.playbooks.items():
            action = playbook["action"]
            rule = playbook["rule"]
            if action == "BlockPeerIP":
                ipaddress.IPv4Address(playbook["source_ip"])
            if (rule in rules or not 30 <= playbook["ttl"] <= 600
                    or not 1 <= playbook["max_age"] <= 180
                    or action not in {"Isolate", "BlockPeerIP"}
                    or (action == "BlockPeerIP" and playbook.get("asset") not in self.assets)):
                raise ValueError(f"Invalid playbook {name}")
            rules.add(rule)
        with self.connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS delivery (
                    id INTEGER PRIMARY KEY, message_id TEXT UNIQUE NOT NULL, payload TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS tasks (
                    id TEXT PRIMARY KEY, payload TEXT NOT NULL, due REAL, done_at REAL
                );
            """)

    @contextmanager
    def connect(self):
        with closing(sqlite3.connect(self.database)) as db, db:
            yield db

    def plan(self, event):
        if event.get("dry_run"):
            return None, None
        for name, playbook in self.playbooks.items():
            if event.get("policy_rule_id") != playbook["rule"] or event.get("status") != playbook["status"]:
                continue
            if any(event.get(field) != playbook[field] for field in ("source_ip", "severity", "direction")
                   if field in playbook):
                continue
            action = playbook["action"]
            asset_id = playbook.get("asset") or next(
                (key for key, asset in self.assets.items() if asset["observed_ip"] == event.get("source_ip")), None)
            notice = f"{name}: source has no eligible inventory entry"
            if asset_id is None or action not in self.assets[asset_id]["actions"]:
                return None, notice
            timestamp = parse_timestamp(event.get("alert_timestamp"))
            if timestamp is None or not 0 <= time.time() - timestamp < playbook["max_age"]:
                return None, f"{name}: alert outside the execution window"
            asset = self.assets[asset_id]
            incident = uuid.uuid5(uuid.NAMESPACE_URL, "ndr:incident:" + event["alert_id"])
            action_id = uuid.uuid5(incident, f"{asset_id}:{action}")
            target = asset["interface"] if action == "Isolate" else event["source_ip"]
            return {
                "case_event": {key: event[key] for key in ("alert_id", "rule", "severity") if key in event},
                "incident_id": str(incident), "action_id": str(action_id),
                "asset_id": asset_id, "ssh_host": asset["ssh_host"], "ssh_user": asset["ssh_user"],
                "ssh_timeout": asset.get("ssh_timeout", 18),
                "action": action, "target": target, "playbook": name, "ttl": playbook["ttl"],
                "deadline": timestamp + playbook["max_age"],
            }, f"{name}: {action} queued for {asset_id}"
        return None, None

    @staticmethod
    def queue_delivery(db, key, message):
        db.execute("INSERT OR IGNORE INTO delivery(message_id, payload) VALUES (?, ?)",
                   (key, json.dumps(message)))

    def stage(self, state_path, ack_path, mode="apply"):
        stream, events = unread_events(state_path, ack_path)
        if not events:
            return
        with self.connect() as db:
            for event in events:
                task, decision = self.plan(event)
                if task and mode != "apply":
                    log.info("response plan mode=%s action=%s asset=%s alert=%s",
                             mode, task["action"], task["asset_id"], event["alert_id"])
                    decision = f"{task['playbook']}: {task['action']} planned for {task['asset_id']} ({mode})"
                    task = None
                message = {"stream": stream, "event": {**event, "playbook_decision": decision}}
                self.queue_delivery(db, f"event:{stream}:{event['sequence']}", message)
                if task:
                    db.execute("INSERT OR IGNORE INTO tasks(id, payload, due) VALUES (?, ?, ?)",
                               (task["action_id"], json.dumps(task), time.time()))
        write_ack(ack_path, stream, events[-1]["sequence"])

    def exchange(self, task, operation):
        command = [
            "/usr/bin/ssh", "-F", "/dev/null", "-T", "-o", "BatchMode=yes",
            "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
            "-o", f"UserKnownHostsFile={self.credentials / 'endpoint-hosts'}",
            "-o", "ConnectTimeout=4", "-i", str(self.credentials / "endpoint-key"),
            f"{task['ssh_user']}@{task['ssh_host']}", "ndr-response",
        ]
        request = {key: task[key] for key in ("action_id", "action", "target", "ttl", "deadline")}
        request.update(case_id=task["incident_id"], operation=operation,
                       release_id=str(uuid.uuid5(uuid.UUID(task["action_id"]), "release")))
        result = subprocess.run(command, input=json.dumps(request) + "\n", capture_output=True,
                                text=True, check=True, timeout=task.get("ssh_timeout", 18))
        return json.loads(result.stdout)["reports"]

    def advance(self, allow_start=True):
        current = time.time()
        with self.connect() as db:
            rows = db.execute("SELECT payload FROM tasks WHERE due <= ? ORDER BY due LIMIT 2", (current,)).fetchall()
            db.execute("DELETE FROM tasks WHERE done_at < ?", (current - 86400,))
        for (payload,) in rows:
            task = json.loads(payload)
            key = task["action_id"]
            undo_id = str(uuid.uuid5(uuid.UUID(key), "release"))
            undo = "Release" if task["action"] == "Isolate" else "UnblockPeerIP"
            expired = current > task["deadline"] + 600
            try:
                operation = "start" if allow_start and time.time() < task["deadline"] else "status"
                reports = [] if expired else self.exchange(task, operation)
                for report in reports:
                    expected = {key: task["action"], undo_id: undo}
                    if (report["case_id"] != task["incident_id"] or report["target"] != task["target"]
                            or report["endpoint"] != task["asset_id"]
                            or expected.get(report["action_id"]) != report["action"]
                            or report["status"] not in {"verified", "failed"}
                            or parse_timestamp(report["timestamp"]) is None):
                        raise ValueError("Unexpected endpoint report")
            except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
                log.warning("endpoint action=%s paused: %s", key, type(exc).__name__)
                reports = []
            if expired:
                reports.append({
                    "action_id": str(uuid.uuid5(uuid.UUID(key), "uncertain")), "action": task["action"],
                    "endpoint": task["asset_id"], "target": task["target"], "status": "failed",
                    "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(),
                    "detail": "Endpoint containment or release could not be confirmed before the deadline",
                })
            done = expired or any(report["action_id"] == undo_id for report in reports)
            with self.connect() as db:
                recorded = list(task.get("recorded_reports", []))
                for report in reports:
                    if report["action_id"] not in recorded:
                        self.queue_delivery(db, "result:" + report["action_id"], {
                            "case_event": task["case_event"], "report": {**report, "playbook": task["playbook"]},
                        })
                        recorded.append(report["action_id"])
                db.execute("UPDATE tasks SET payload = ?, due = ?, done_at = ? WHERE id = ?",
                           (json.dumps({**task, "recorded_reports": recorded}),
                            None if done else time.time() + 5, current if done else None, key))

    def publish(self, client):
        with self.connect() as db:
            rows = db.execute("SELECT id, payload FROM delivery ORDER BY id LIMIT 50").fetchall()
        for row_id, payload in rows:
            message = json.loads(payload)
            if "event" in message:
                deliver_event(client, message["stream"], message["event"])
            else:
                case, _ = client.case_for(message["case_event"])
                client.deliver_endpoint_result({**message["report"], "case_id": case["id"]}, managed=True)
            with self.connect() as db:
                db.execute("DELETE FROM delivery WHERE id = ?", (row_id,))

    def run(self, client, state, ack, once, mode):
        if once:
            self.stage(state, ack, mode)
            self.advance(allow_start=mode == "apply")
            self.publish(client)
            return
        def publish_loop():
            while True:
                try:
                    self.publish(client)
                except (OSError, ValueError, sqlite3.Error) as exc:
                    log.warning("case delivery paused: %s", type(exc).__name__)
                time.sleep(5)

        threading.Thread(target=publish_loop, daemon=True, name="kibana-cases").start()
        while True:
            self.stage(state, ack, mode)
            self.advance(allow_start=mode == "apply")
            time.sleep(2)


def unread_events(state_path, ack_path):
    try:
        with state_path.open(encoding="utf-8") as f:
            state = json.load(f)
    except FileNotFoundError:
        return None, []
    stream = state.get("stream")
    if not stream:
        return None, []
    try:
        with ack_path.open(encoding="utf-8") as f:
            ack = json.load(f)
    except FileNotFoundError:
        ack = {}
    last = ack.get("sequence", 0) if ack.get("stream") == stream else 0
    return stream, [event for event in state["events"] if event["sequence"] > last]


def write_ack(ack_path, stream, sequence):
    tmp = ack_path.with_suffix(".tmp")
    with tmp.open("w", encoding="utf-8") as f:
        json.dump({"stream": stream, "sequence": sequence}, f)
        f.flush()
        os.fsync(f.fileno())
    tmp.replace(ack_path)


def deliver_event(client, stream, event):
    case_id, created_at = client.deliver(stream, event)
    detected = parse_timestamp(event.get("alert_timestamp"))
    creation = parse_timestamp(created_at)
    verified = event.get("verified_at")
    log.info("delivered %s alert=%s case=%s alert_to_case_s=%s alert_to_verified_block_s=%s",
             event["status"], event["alert_id"], case_id,
             round(creation - detected, 3) if detected is not None and creation is not None else None,
             round(verified - detected, 3) if detected is not None and verified is not None else None)


def sync_events(client, state_path, ack_path):
    stream, events = unread_events(state_path, ack_path)
    for event in events:
        deliver_event(client, stream, event)
        write_ack(ack_path, stream, event["sequence"])
    return len(events)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--once", action="store_true", help="deliver one snapshot of the outbox and exit")
    mode.add_argument("--endpoint-result", type=Path, help="append a completed endpoint result to its existing case")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    credentials = Path(os.environ["CREDENTIALS_DIRECTORY"])
    api_key = (credentials / "kibana-api-key").read_text(encoding="utf-8").strip()
    if not api_key:
        raise ValueError("Kibana API key is empty")
    ca = ssl.create_default_context(cafile=str(credentials / "kibana-ca"))
    client = KibanaCases(os.environ.get("NDR_KIBANA_URL", "https://192.168.230.131:5601"),
                         f"ApiKey {api_key}", ca)
    state = Path(os.environ.get("NDR_STATE_FILE", "/var/lib/ndr/state.json"))
    ack = Path(os.environ.get("NDR_CASES_ACK_FILE", "/var/lib/ndr-cases/ack.json"))
    import fcntl
    if args.endpoint_result:
        # Serialize imports while leaving alert delivery running.
        with ack.with_name("endpoint.lock").open("a") as endpoint_lock:
            fcntl.flock(endpoint_lock, fcntl.LOCK_EX)
            report = json.loads(args.endpoint_result.read_text(encoding="utf-8-sig"))
            case_id = client.deliver_endpoint_result(report)
            log.info("Recorded endpoint response in case %s", case_id)
        return 0

    # systemd runs a single worker. This also guards against a manual --once on ELK.
    with ack.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        database = ack.with_name("workflow.db")
        mode = os.environ.get("NDR_AUTO_ENDPOINT", "0")
        if mode not in {"0", "1", "plan"}:
            raise ValueError("NDR_AUTO_ENDPOINT must be 0, 1 or plan")
        if mode != "0" or database.exists():
            legacy_queue = ack.with_name("endpoint-queue.json")
            if legacy_queue.exists() and json.loads(legacy_queue.read_text(encoding="utf-8")):
                raise ValueError("Drain the legacy endpoint queue before enabling the response workflow")
            policy = Path(os.environ.get("NDR_RESPONSE_POLICY", "/etc/ndr/response-policy.toml"))
            ResponseWorkflow(database, policy, credentials).run(
                client, state, ack, args.once, {"1": "apply", "0": "paused", "plan": "plan"}[mode])
            return 0
        delay = 5
        while True:
            try:
                sync_events(client, state, ack)
                delay = 5
            except (OSError, ValueError, KeyError) as e:
                code = f" HTTP {e.code}" if isinstance(e, urllib.error.HTTPError) else ""
                log.error("case delivery paused: %s%s", type(e).__name__, code)
                if args.once:
                    return 1
                delay = min(delay * 2, 60)
            if args.once:
                return 0
            time.sleep(delay)


if __name__ == "__main__":
    raise SystemExit(main())
