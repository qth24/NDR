#!/usr/bin/env python3
"""Deliver committed NDR response events to Elastic Security Cases."""
import argparse
import datetime as dt
import hashlib
import json
import logging
import os
from pathlib import Path
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

OWNER = "securitySolution"
log = logging.getLogger("ndr-cases")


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

    def deliver(self, stream, event):
        case, created = self.case_for(event)
        case_id = case["id"]
        comments = "/api/cases/" + urllib.parse.quote(case_id, safe="") + "/comments"
        marker = f"<!-- ndr-event:{stream}:{event['sequence']} -->"
        page = 1
        while not created:
            result = self.request("GET", comments + "/_find", page=page, perPage=100)
            if any(marker in item.get("comment", "") for item in result["comments"]):
                return case_id, case.get("created_at")
            if page * 100 >= result["total"] or not result["comments"]:
                break
            page += 1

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
              ("reason", "Reason"), ("expires_at", "Block expires"), ("pf_state_cleanup", "pf state cleanup"),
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


def sync_events(client, state_path, ack_path):
    try:
        with state_path.open(encoding="utf-8") as f:
            state = json.load(f)
    except FileNotFoundError:
        return 0
    stream = state.get("stream")
    if not stream:
        return 0  # Older response version or new service waiting for its first cycle.
    try:
        with ack_path.open(encoding="utf-8") as f:
            ack = json.load(f)
    except FileNotFoundError:
        ack = {}
    last = ack.get("sequence", 0) if ack.get("stream") == stream else 0
    count = 0
    for event in state["events"]:
        if event["sequence"] <= last:
            continue
        case_id, created_at = client.deliver(stream, event)
        tmp = ack_path.with_suffix(".tmp")
        with tmp.open("w", encoding="utf-8") as f:
            json.dump({"stream": stream, "sequence": event["sequence"]}, f)
            f.flush()
            os.fsync(f.fileno())
        tmp.replace(ack_path)
        detected = parse_timestamp(event.get("alert_timestamp"))
        creation = parse_timestamp(created_at)
        verified = event.get("verified_at")
        log.info("delivered %s alert=%s case=%s alert_to_case_s=%s alert_to_verified_block_s=%s",
                 event["status"], event["alert_id"], case_id,
                 round(creation - detected, 3) if creation is not None and detected is not None else None,
                 round(verified - detected, 3) if verified is not None and detected is not None else None)
        count += 1
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--once", action="store_true", help="deliver one snapshot of the outbox and exit")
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
    # systemd runs a single worker. This also guards against a manual --once on ELK.
    import fcntl
    with ack.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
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
