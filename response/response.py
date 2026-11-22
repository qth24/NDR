#!/usr/bin/env python3
"""NDR lab automated response (NT534).

Polls Elastic Security alerts produced by the "NDR - *" rules, decides whether the
source IP may be blocked, adds it to the pfSense alias `blocked_ips` through the
pfSense REST API with a TTL, removes it again when the TTL expires, and e-mails a
notification.

Safety: hard whitelist, WAN-only blocking, TTL on every block, max concurrent
blocks, reconcile with the real alias on start-up, --dry-run mode.

Secrets are read from a KEY=VALUE file (systemd credential `secrets`, i.e.
/root/.ndr-secrets on ELK). Nothing secret is ever logged.
"""
import argparse
import datetime as dt
import ipaddress
import json
import logging
import os
import signal
import smtplib
import ssl
import sys
import time
import urllib.error
import urllib.request
from email.message import EmailMessage

# --------------------------------------------------------------------------- config
POLL_SECONDS = 5                    # response loop period
BLOCK_TTL_SECONDS = int(os.environ.get("NDR_TTL_SECONDS", "600"))  # block duration, then auto-remove
MAX_CONCURRENT_BLOCKS = 5           # never more IPs than this in blocked_ips
ALERT_LOOKBACK_SECONDS = 900        # how far back to look for unprocessed alerts
PROCESSED_KEEP_SECONDS = 86400      # forget processed alert ids after this
APPLY_VERIFY_SECONDS = 15           # wait this long for pf to load the alias after apply
LIVE_CHECK_SECONDS = 30             # compare live pf table with wanted blocks this often

BLOCKABLE_NETS = ["192.168.85.0/24"]            # WAN: only these sources may be blocked
WHITELIST_IPS = [
    "192.168.85.1",     # host
    "192.168.85.2",     # VMware NAT gateway
    "192.168.85.87",    # pfSense WAN
    "192.168.230.131",  # ELK
    "192.168.230.130",  # Sensor
    "192.168.217.129",  # Ubuntu victim
    "192.168.217.130",  # Windows victim
]
WHITELIST_NETS = [
    "192.168.217.0/24",  # LAN
    "192.168.230.0/24",  # MGMT
    "127.0.0.0/8",
    "169.254.0.0/16",
    "fe80::/10",
    "::1/128",
]

TAG_BLOCK = "ndr-auto-block"
TAG_ALERT_ONLY = "ndr-alert-only"
ALERTS_INDEX = ".alerts-security.alerts-default"
ALIAS_NAME = "blocked_ips"
DETAIL_PREFIX = "NDR auto-block"

ES_URL = "https://192.168.230.131:9200"
ES_USER = "response_reader"
ES_PASSWORD_KEY = "USER_RESPONSE_READER_PASSWORD"

SECRETS_FILE = os.path.join(os.environ.get("CREDENTIALS_DIRECTORY", "/root"),
                            "secrets" if "CREDENTIALS_DIRECTORY" in os.environ else ".ndr-secrets")
PFSENSE_CA = os.path.join(os.environ["CREDENTIALS_DIRECTORY"], "pfsense-ca") if "CREDENTIALS_DIRECTORY" in os.environ else None
ES_CA = os.path.join(os.environ["CREDENTIALS_DIRECTORY"], "es-ca") if "CREDENTIALS_DIRECTORY" in os.environ else "/etc/elasticsearch/certs/http_ca.crt"
STATE_FILE = os.environ.get("NDR_STATE_FILE", "/var/lib/ndr/state.json")
LOG_FILE = os.environ.get("NDR_LOG_FILE", "/var/log/ndr-response.log")

log = logging.getLogger("ndr-response")


# --------------------------------------------------------------------------- policy (pure)
def _in_any(ip, nets):
    return any(ip in ipaddress.ip_network(n) for n in nets)


def decide(ip_str, tags, current_blocks, max_blocks=MAX_CONCURRENT_BLOCKS):
    """Pure blocking policy.

    ip_str: source IP of the alert (str or None)
    tags: rule tags of the alert
    current_blocks: iterable of IPs currently blocked by us
    Returns (action, reason); action in {"block", "extend", "alert_only"}.
    """
    if not ip_str:
        return "alert_only", "no source IP in alert"
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return "alert_only", f"invalid source IP {ip_str!r}"
    if str(ip) in WHITELIST_IPS or _in_any(ip, WHITELIST_NETS):
        return "alert_only", "source is whitelisted (lab infrastructure / LAN / MGMT)"
    if TAG_BLOCK not in (tags or []):
        return "alert_only", f"rule is {TAG_ALERT_ONLY} (not allowed to block)"
    if not _in_any(ip, BLOCKABLE_NETS):
        return "alert_only", "source outside WAN range, traffic does not cross pfSense"
    current = {str(ipaddress.ip_address(x)) for x in current_blocks}
    if str(ip) in current:
        return "extend", "already blocked, TTL extended"
    if len(current) >= max_blocks:
        return "alert_only", f"limit of {max_blocks} concurrent blocks reached"
    return "block", "WAN source, rule allows auto-block"


def extract_source_ip(alert):
    """Find the attacker IP in an Elastic Security alert document (_source)."""
    # threshold rules: kibana.alert.threshold_result.terms = [{field, value}]
    thr = _get(alert, "kibana.alert.threshold_result.terms")
    if isinstance(thr, list):
        for t in thr:
            if isinstance(t, dict) and t.get("field") in ("source.ip", "zeek.notice.src"):
                return str(t.get("value"))
    for path in ("source.ip", "zeek.notice.src", "kibana.alert.ancestors.source.ip"):
        v = _get(alert, path)
        if isinstance(v, list):
            v = v[0] if v else None
        if v:
            return str(v)
    return None


def _get(doc, dotted):
    """Read a field that may be stored flat ('a.b.c') or nested ({'a':{'b':...}})."""
    if dotted in doc:
        return doc[dotted]
    cur = doc
    parts = dotted.split(".")
    i = 0
    while i < len(parts):
        if not isinstance(cur, dict):
            return None
        # allow partially flattened keys
        for j in range(len(parts), i, -1):
            k = ".".join(parts[i:j])
            if k in cur:
                cur = cur[k]
                i = j
                break
        else:
            return None
    return cur


# --------------------------------------------------------------------------- helpers
def read_secrets(path=SECRETS_FILE):
    env = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def now():
    return time.time()


def iso(ts):
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).astimezone().isoformat(timespec="seconds")


class State:
    def __init__(self, path=STATE_FILE):
        self.path = path
        self.blocks = {}      # ip -> {"expires": ts, "since": ts, "rule": str}
        self.processed = {}   # alert_id -> ts
        self.fresh = not os.path.exists(path)
        self.load()

    def load(self):
        try:
            with open(self.path) as f:
                d = json.load(f)
            self.blocks = d.get("blocks", {})
            self.processed = d.get("processed", {})
        except FileNotFoundError:
            pass

    def save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"blocks": self.blocks, "processed": self.processed}, f, indent=1)
        os.replace(tmp, self.path)

    def prune(self):
        cut = now() - PROCESSED_KEEP_SECONDS
        self.processed = {k: v for k, v in self.processed.items() if v >= cut}


# --------------------------------------------------------------------------- pfSense
class PfSense:
    def __init__(self, secrets, dry_run=False):
        self.url = secrets["PFSENSE_API_URL"].rstrip("/")
        self.key = secrets["PFSENSE_API_KEY"]
        self.ctx = ssl.create_default_context(cafile=PFSENSE_CA or secrets["PFSENSE_CA_FILE"])
        self.dry_run = dry_run

    def _api(self, method, path, body=None):
        req = urllib.request.Request(self.url + path, method=method,
                                     data=json.dumps(body).encode() if body is not None else None,
                                     headers={"x-api-key": self.key, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=30) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"pfSense API HTTP {e.code} {method} {path}: {e.read().decode()[:300]}") from None

    def alias(self):
        for a in self._api("GET", "/api/v2/firewall/aliases")["data"]:
            if a["name"] == ALIAS_NAME:
                return a
        raise RuntimeError(f"alias {ALIAS_NAME} not found")

    def addresses(self):
        return list(self.alias().get("address") or [])

    def live(self):
        """Entries of the pf table actually loaded in the firewall (not the config)."""
        for t in self._api("GET", "/api/v2/diagnostics/tables")["data"]:
            if t.get("name") == ALIAS_NAME:
                return {str(x) for x in (t.get("entries") or [])}
        return set()

    def _patch(self, addr, det):
        a = self.alias()
        self._api("PATCH", "/api/v2/firewall/alias", {"id": a["id"], "address": addr, "detail": det})

    def _apply_wait(self, want):
        """Apply and wait until the live pf table equals `want`."""
        self._api("POST", "/api/v2/firewall/apply")
        for _ in range(APPLY_VERIFY_SECONDS):
            time.sleep(1)
            if self.live() == set(want):
                return True
        return False

    def sync(self, addr, det, force=False):
        """Write the alias and make sure pf really loaded it.

        pfSense 2.9.0 only reloads pf when the generated ruleset differs from the
        last one it loaded, and a concurrent filter run started from an older
        config can flush the table afterwards. So: verify the live table, and if
        it is out of sync force a reload by writing a different config first.
        """
        if not force:
            self._patch(addr, det)
            if self._apply_wait(addr):
                return True
        log.warning("pf table %s out of sync with alias (live=%s, want=%s) -> forcing reload",
                    ALIAS_NAME, sorted(self.live()), sorted(addr))
        if addr:
            self._patch([], [])          # different ruleset -> real reload ...
            self._apply_wait([])
            self._patch(addr, det)       # ... then the wanted one -> real reload again
            ok = self._apply_wait(addr)
        else:
            self._api("DELETE", f"/api/v2/diagnostics/table?id={ALIAS_NAME}")   # flush stale entries
            ok = self.live() == set()
        log.log(logging.INFO if ok else logging.ERROR, "forced reload %s: live=%s",
                "ok" if ok else "FAILED", sorted(self.live()))
        return ok

    def _current(self):
        a = self.alias()
        addr, det = list(a.get("address") or []), list(a.get("detail") or [])
        return addr, (det + [""] * len(addr))[:len(addr)]

    def add(self, ip, note):
        if self.dry_run:
            log.info("[dry-run] would add %s to %s", ip, ALIAS_NAME)
            return True
        addr, det = self._current()
        if ip not in addr:
            addr.append(ip)
            det.append(f"{DETAIL_PREFIX} {note}"[:200])
        self.sync(addr, det)
        ok = ip in self.addresses() and ip in self.live()
        if not ok:
            log.error("verification failed: %s not enforced in %s after add (alias=%s live=%s)",
                      ip, ALIAS_NAME, self.addresses(), sorted(self.live()))
        return ok

    def remove(self, ip):
        if self.dry_run:
            log.info("[dry-run] would remove %s from %s", ip, ALIAS_NAME)
            return True
        addr, det = self._current()
        if ip in addr:
            i = addr.index(ip)
            addr.pop(i)
            det.pop(i)
        self.sync(addr, det)
        ok = ip not in self.addresses() and ip not in self.live()
        if not ok:
            log.error("verification failed: %s still in %s after remove (alias=%s live=%s)",
                      ip, ALIAS_NAME, self.addresses(), sorted(self.live()))
        return ok


# --------------------------------------------------------------------------- Elasticsearch
class Alerts:
    def __init__(self, secrets):
        self.auth = "Basic " + __import__("base64").b64encode(
            f"{ES_USER}:{secrets[ES_PASSWORD_KEY]}".encode()).decode()
        self.ctx = ssl.create_default_context(cafile=ES_CA)

    def fetch(self, since_ts):
        q = {
            "size": 200,
            "sort": [{"@timestamp": "asc"}],
            "query": {"bool": {"filter": [
                {"terms": {"kibana.alert.rule.tags": [TAG_BLOCK, TAG_ALERT_ONLY]}},
                {"range": {"@timestamp": {"gte": int(since_ts * 1000), "format": "epoch_millis"}}},
            ]}},
        }
        req = urllib.request.Request(f"{ES_URL}/{ALERTS_INDEX}/_search", method="POST",
                                     data=json.dumps(q).encode(),
                                     headers={"Authorization": self.auth, "Content-Type": "application/json"})
        with urllib.request.urlopen(req, context=self.ctx, timeout=30) as r:
            hits = json.load(r)["hits"]["hits"]
        return [(h["_id"], h["_source"]) for h in hits]


# --------------------------------------------------------------------------- e-mail
class Mailer:
    def __init__(self, secrets):
        self.s = secrets
        self.enabled = all(secrets.get(k) for k in ("SMTP_HOST", "MAIL_FROM", "MAIL_TO"))
        if not self.enabled:
            log.warning("email chưa được cấu hình (SMTP_HOST/MAIL_FROM/MAIL_TO missing) - email disabled")

    def send(self, subject, body):
        if not self.enabled:
            log.info("email chưa được cấu hình - skipped: %s", subject)
            return
        msg = EmailMessage()
        msg["Subject"], msg["From"], msg["To"] = subject, self.s["MAIL_FROM"], self.s["MAIL_TO"]
        msg.set_content(body)
        port = int(self.s.get("SMTP_PORT") or 587)
        try:
            ctx = ssl.create_default_context()
            if port == 465:
                srv = smtplib.SMTP_SSL(self.s["SMTP_HOST"], port, context=ctx, timeout=20)
            else:
                srv = smtplib.SMTP(self.s["SMTP_HOST"], port, timeout=20)
                srv.ehlo()
                if srv.has_extn("starttls"):
                    srv.starttls(context=ctx)
                    srv.ehlo()
            with srv:
                if self.s.get("SMTP_USER"):
                    srv.login(self.s["SMTP_USER"], self.s.get("SMTP_PASS", ""))
                srv.send_message(msg)
            log.info("email sent: %s", subject)
        except Exception as e:  # never let mail break blocking
            log.error("email failed: %s: %s", type(e).__name__, e)


# --------------------------------------------------------------------------- engine
class Responder:
    def __init__(self, secrets, dry_run):
        self.dry_run = dry_run
        # dry-run keeps its own state so simulated blocks are never replayed for real
        self.state = State(STATE_FILE.replace(".json", "-dryrun.json") if dry_run else STATE_FILE)
        self.pf = PfSense(secrets, dry_run)
        self.alerts = Alerts(secrets)
        self.mail = Mailer(secrets)
        self.started = now()
        self.last_live_check = 0.0

    def reconcile(self):
        """Make alias and state agree; never leave orphan IPs behind."""
        try:
            real = set(self.pf.addresses())
        except Exception as e:
            log.error("reconcile: cannot read alias: %s", e)
            return
        for ip in sorted(real - set(self.state.blocks)):
            log.warning("reconcile: orphan %s in %s (not in state) -> removing", ip, ALIAS_NAME)
            self.pf.remove(ip)
        for ip, b in list(self.state.blocks.items()):
            if b["expires"] <= now():
                continue  # expiry loop removes it
            if ip not in real and not self.dry_run:
                log.warning("reconcile: %s in state but not in alias -> re-adding until %s", ip, iso(b["expires"]))
                self.pf.add(ip, b.get("rule", ""))
        self.state.save()

    def check_enforced(self):
        """Every LIVE_CHECK_SECONDS: honour manual unblocks, then make the live pf table equal the alias."""
        if self.dry_run or now() - self.last_live_check < LIVE_CHECK_SECONDS:
            return
        self.last_live_check = now()
        want = {ip for ip, b in self.state.blocks.items() if b["expires"] > now()}
        live, alias = self.pf.live(), set(self.pf.addresses())
        # Manual unblock by an operator = IP removed from the alias config
        # (Firewall > Aliases, or ndr-blocked-ips.py remove). Respect it: forget the
        # block instead of re-adding it. (A pf-only drift keeps the IP in the alias.)
        for ip in sorted(want - alias):
            b = self.state.blocks.pop(ip)
            want.discard(ip)
            log.warning("manual unblock detected: %s removed from alias %s by operator -> dropped from state",
                        ip, ALIAS_NAME)
            self.mail.send(f"[NDR] {ip} unblocked manually",
                           f"IP {ip} was removed from {ALIAS_NAME} by an operator at {iso(now())}.\n"
                           f"Rule: {b.get('rule')}\nBlocked since: {iso(b['since'])}\n")
        self.state.save()
        # Target = the alias config (what the operator sees; it contains all our blocks).
        if live == alias:
            return
        log.warning("enforcement drift: alias=%s live=%s -> resync pf to the alias",
                    sorted(alias), sorted(live))
        addr, det = self.pf._current()
        self.pf.sync(addr, det, force=True)   # plain apply is a no-op when only pf drifted

    def expire(self):
        for ip, b in list(self.state.blocks.items()):
            if b["expires"] <= now():
                ok = self.pf.remove(ip)
                log.info("unblock %s (TTL expired) ok=%s", ip, ok)
                if ok:
                    del self.state.blocks[ip]
                    self.state.save()
                    self.mail.send(f"[NDR] Unblocked {ip}",
                                   f"IP {ip} was removed from {ALIAS_NAME} at {iso(now())} (TTL expired).\n"
                                   f"Rule: {b.get('rule')}\nBlocked since: {iso(b['since'])}\n")

    def handle(self, alert_id, a):
        rule = _get(a, "kibana.alert.rule.name") or "?"
        tags = _get(a, "kibana.alert.rule.tags") or []
        ip = extract_source_ip(a)
        ts = _get(a, "@timestamp")
        action, reason = decide(ip, tags, self.state.blocks.keys())
        log.info("alert %s rule=%r src=%s tags=%s -> %s (%s)", alert_id, rule, ip, tags, action, reason)
        exp = now() + BLOCK_TTL_SECONDS
        if action == "block":
            ok = self.pf.add(ip, f"{rule} {iso(now())}")
            if ok:
                self.state.blocks[ip] = {"expires": exp, "since": now(), "rule": rule}
                log.info("%s %s until %s", "[dry-run] would block" if self.dry_run else "BLOCKED", ip, iso(exp))
                result = f"BLOCKED for {BLOCK_TTL_SECONDS} s (until {iso(exp)})"
            else:
                result = "block FAILED (see log)"
        elif action == "extend":
            self.state.blocks[ip]["expires"] = exp
            result = f"already blocked, TTL extended until {iso(exp)}"
        else:
            result = f"NOT blocked: {reason}"
        self.state.save()
        self.mail.send(f"[NDR] {rule}: {ip} - {'blocked' if action != 'alert_only' else 'not blocked'}",
                       f"Attack:  {rule}\nSource:  {ip}\nAlert time: {ts}\nAction:  {result}\n"
                       f"Reason:  {reason}\nTTL:     {BLOCK_TTL_SECONDS} s\nAlert id: {alert_id}\n"
                       f"{'(dry-run, no API call)' if self.dry_run else ''}\n")

    def baseline(self):
        """First start (no state file): mark existing alerts as processed, act only on new ones."""
        n = 0
        for alert_id, _ in self.alerts.fetch(max(now() - ALERT_LOOKBACK_SECONDS, 0)):
            self.state.processed[alert_id] = now()
            n += 1
        self.state.save()
        log.info("first start: %d existing alerts marked as processed (no action)", n)

    def poll(self):
        since = max(now() - ALERT_LOOKBACK_SECONDS, 0)
        for alert_id, a in self.alerts.fetch(since):
            if alert_id in self.state.processed:
                continue
            try:
                self.handle(alert_id, a)
            finally:
                self.state.processed[alert_id] = now()
                self.state.save()

    def run(self, once=False):
        log.info("ndr-response starting (dry_run=%s, ttl=%ss, max=%s, poll=%ss)",
                 self.dry_run, BLOCK_TTL_SECONDS, MAX_CONCURRENT_BLOCKS, POLL_SECONDS)
        if self.state.fresh:
            self.baseline()
        self.reconcile()
        stop = {"v": False}
        signal.signal(signal.SIGTERM, lambda *_: stop.__setitem__("v", True))
        while not stop["v"]:
            try:
                self.expire()
                self.poll()
                self.check_enforced()
                self.state.prune()
            except Exception as e:
                log.error("loop error: %s: %s", type(e).__name__, e)
            if once:
                break
            time.sleep(POLL_SECONDS)
        log.info("ndr-response stopped")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--dry-run", action="store_true", help="log actions only, never call the pfSense API to change anything")
    ap.add_argument("--once", action="store_true", help="single iteration (testing)")
    args = ap.parse_args()
    handlers = [logging.StreamHandler(sys.stdout)]
    try:
        handlers.append(logging.FileHandler(LOG_FILE))
    except OSError:
        pass
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", handlers=handlers)
    Responder(read_secrets(), args.dry_run).run(once=args.once)


if __name__ == "__main__":
    main()
