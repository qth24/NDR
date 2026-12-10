#!/usr/bin/env python3
"""NDR lab automated response (NT534).

Polls Elastic Security alerts produced by the "NDR - *" rules and blocks through the
pfSense REST API, always with a TTL, removing the block again when it expires:

- tag `ndr-auto-block`     (phase 5): block the attack SOURCE (source.ip) in alias
                                      `blocked_ips` (WAN inbound attacks).
- tag `ndr-auto-block-dst` (phase 6): block the attacker DESTINATION (destination.ip,
                                      C2 / exfil server) in alias `blocked_dst_ips`
                                      (LAN egress rule). The infected LAN host
                                      (source.ip) is never blocked; it is reported
                                      for manual investigation / isolation.
- tag `ndr-alert-only`:              log + e-mail, never block.

After an IP is added to an alias, existing pf states involving it are killed (pf is
stateful: an open UDP/TCP flow would otherwise keep passing until its state expires).

Safety: hard whitelist, WAN-range only (192.168.85.0/24), TTL on every block, max
concurrent blocks per alias, de-duplication (extend TTL only), reconcile with the
real aliases on start-up, --dry-run mode.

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
import urllib.parse
import urllib.request
import uuid
from email.message import EmailMessage

# --------------------------------------------------------------------------- config
POLL_SECONDS = 5                    # response loop period
BLOCK_TTL_SECONDS = int(os.environ.get("NDR_TTL_SECONDS", "600"))  # block duration, then auto-remove
MAX_CONCURRENT_BLOCKS = 5           # never more IPs than this in EACH alias
ALERT_LOOKBACK_SECONDS = 900        # how far back to look for unprocessed alerts
PROCESSED_KEEP_SECONDS = 86400      # forget processed alert ids after this
RETRY_WINDOW_SECONDS = 900          # do not initiate containment for stale alerts
CASES_ENABLED = os.environ.get("NDR_CASES_ENABLED") == "1"
CASES_ACK_FILE = os.environ.get("NDR_CASES_ACK_FILE", "/var/lib/ndr-cases/ack.json")
APPLY_VERIFY_SECONDS = 15           # wait this long for pf to load the alias after apply
LIVE_CHECK_SECONDS = 30             # compare live pf table with wanted blocks this often

BLOCKABLE_NETS = ["192.168.85.0/24"]            # WAN: only these sources may be blocked
BLOCKABLE_DST_NETS = ["192.168.85.0/24"]        # lab "Internet": only these destinations may be blocked
WHITELIST_IPS = [
    "192.168.85.1",     # host
    "192.168.85.2",     # VMware NAT gateway + DNS of ELK/Sensor/victim (blocking it kills their DNS)
    "192.168.85.87",    # pfSense WAN
    "192.168.217.2",    # pfSense LAN
    "192.168.230.2",    # pfSense MGMT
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
    "0.0.0.0/32",
    "fe80::/10",
    "::1/128",
]

TAG_BLOCK = "ndr-auto-block"
TAG_BLOCK_DST = "ndr-auto-block-dst"
TAG_ALERT_ONLY = "ndr-alert-only"
ALERTS_INDEX = ".alerts-security.alerts-default"
ALIAS_NAME = "blocked_ips"          # source blocks (phase 5)
ALIAS_DST = "blocked_dst_ips"       # destination blocks (phase 6)
ALIASES = (ALIAS_NAME, ALIAS_DST)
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


def _whitelisted(ip):
    return str(ip) in WHITELIST_IPS or _in_any(ip, WHITELIST_NETS)


def decide(ip_str, tags, current_blocks, max_blocks=MAX_CONCURRENT_BLOCKS):
    """Pure blocking policy for attack SOURCES (alias blocked_ips).

    ip_str: source IP of the alert (str or None)
    tags: rule tags of the alert
    current_blocks: iterable of IPs currently blocked by us in blocked_ips
    Returns (action, reason); action in {"block", "extend", "alert_only"}.
    """
    if not ip_str:
        return "alert_only", "no source IP in alert"
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return "alert_only", f"invalid source IP {ip_str!r}"
    if _whitelisted(ip):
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


def decide_dst(ip_str, tags, current_blocks, max_blocks=MAX_CONCURRENT_BLOCKS):
    """Pure blocking policy for attacker DESTINATIONS (alias blocked_dst_ips).

    ip_str: destination IP of the alert (C2 / exfil server), str or None
    tags: rule tags of the alert (must contain ndr-auto-block-dst)
    current_blocks: IPs currently blocked by us in blocked_dst_ips (limit counted per alias)
    Returns (action, reason); action in {"block", "extend", "alert_only"}.
    """
    if not ip_str:
        return "alert_only", "no destination IP in alert"
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return "alert_only", f"invalid destination IP {ip_str!r}"
    if _whitelisted(ip):
        return "alert_only", "destination is whitelisted (lab infrastructure / LAN / MGMT)"
    if TAG_BLOCK_DST not in (tags or []):
        return "alert_only", f"rule is not {TAG_BLOCK_DST} (not allowed to block destinations)"
    if not _in_any(ip, BLOCKABLE_DST_NETS):
        return "alert_only", "destination outside the lab WAN range 192.168.85.0/24"
    current = {str(ipaddress.ip_address(x)) for x in current_blocks}
    if str(ip) in current:
        return "extend", "destination already blocked, TTL extended"
    if len(current) >= max_blocks:
        return "alert_only", f"limit of {max_blocks} concurrent destination blocks reached"
    return "block", "external C2/exfil destination, rule allows auto-block"


def _first(v):
    if isinstance(v, list):
        v = v[0] if v else None
    return str(v) if v not in (None, "") else None


def extract_source_ip(alert):
    """Find the attacker IP in an Elastic Security alert document (_source)."""
    # threshold rules: kibana.alert.threshold_result.terms = [{field, value}]
    thr = _get(alert, "kibana.alert.threshold_result.terms")
    if isinstance(thr, list):
        for t in thr:
            if isinstance(t, dict) and t.get("field") in ("source.ip", "zeek.notice.src"):
                return str(t.get("value"))
    for path in ("source.ip", "zeek.notice.src", "kibana.alert.ancestors.source.ip"):
        v = _first(_get(alert, path))
        if v:
            return v
    return None


def extract_destination_ip(alert):
    """Find the C2 / exfil server (destination) in an alert or original event (_source)."""
    for path in ("destination.ip", "zeek.notice.dst", "zeek.notice.id.resp_h"):
        v = _first(_get(alert, path))
        if v:
            return v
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


def migrate_state(d):
    """Old (phase 5) state: {"blocks": {ip: {...}}} -> {"blocks": {alias: {ip: {...}}}}."""
    blocks = d.get("blocks") or {}
    if d.get("version") == 2 or (blocks and all(k in ALIASES for k in blocks)):
        by_alias = {a: dict(blocks.get(a) or {}) for a in ALIASES}
    else:
        by_alias = {a: {} for a in ALIASES}
        by_alias[ALIAS_NAME] = dict(blocks)        # every phase-5 block was a source block
    return by_alias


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


def write_json(path, data):
    tmp = str(path) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=True)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


class State:
    """Blocks per alias + processed alert ids, persisted as JSON (version 2).

    `blocks` (property) is the blocked_ips dict, kept for phase-5 code/tests.
    """

    def __init__(self, path=STATE_FILE):
        self.path = path
        self.by_alias = {a: {} for a in ALIASES}   # alias -> ip -> {"expires", "since", "rule", ...}
        self.processed = {}                         # alert_id -> ts
        self.pending = {}                           # alert_id -> persisted retry and block intent
        self.events = []
        self.sequence = 0
        self.stream = uuid.uuid4().hex
        self.fresh = not os.path.exists(path)
        self.migrated = False
        self.load()

    @property
    def blocks(self):
        return self.by_alias[ALIAS_NAME]

    @blocks.setter
    def blocks(self, value):
        self.by_alias[ALIAS_NAME] = value

    def load(self):
        try:
            with open(self.path) as f:
                d = json.load(f)
        except FileNotFoundError:
            return
        self.migrated = d.get("version") != 2
        self.by_alias = migrate_state(d)
        self.processed = d.get("processed", {})
        self.pending = d.get("pending", {})
        self.events = d.get("events", [])
        self.sequence = d.get("sequence", 0)
        self.stream = d.get("stream", self.stream)

    def save(self):
        write_json(self.path, {"version": 2, "blocks": self.by_alias, "processed": self.processed,
                              "pending": self.pending, "events": self.events,
                              "stream": self.stream, "sequence": self.sequence})

    def acknowledge_events(self, path):
        try:
            with open(path, encoding="utf-8") as f:
                ack = json.load(f)
            if ack["stream"] != self.stream or not 0 <= ack["sequence"] <= self.sequence:
                return
            self.events = [e for e in self.events if e["sequence"] > ack["sequence"]]
        except FileNotFoundError:
            pass
        except (OSError, ValueError, KeyError, TypeError) as e:
            log.warning("cannot read case delivery checkpoint: %s", type(e).__name__)

    def prune(self):
        cut = now() - PROCESSED_KEEP_SECONDS
        self.processed = {k: v for k, v in self.processed.items() if v >= cut}


# --------------------------------------------------------------------------- pfSense
class PfSense:
    """REST API client bound to ONE alias (blocked_ips or blocked_dst_ips)."""

    def __init__(self, secrets, dry_run=False, alias=ALIAS_NAME):
        self.url = secrets["PFSENSE_API_URL"].rstrip("/")
        self.key = secrets["PFSENSE_API_KEY"]
        self.ctx = ssl.create_default_context(cafile=PFSENSE_CA or secrets["PFSENSE_CA_FILE"])
        self.dry_run = dry_run
        self.name = alias

    def _api(self, method, path, body=None):
        # RESTAPI reads parameters ONLY from the body when Content-Type: application/json is
        # sent; with that header a query-string filter is silently ignored (GET returns all
        # objects). So the header goes out only together with a body.
        headers = {"x-api-key": self.key}
        if body is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.url + path, method=method,
                                     data=json.dumps(body).encode() if body is not None else None,
                                     headers=headers)
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=30) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"pfSense API HTTP {e.code} {method} {path}: {e.read().decode()[:300]}") from None

    def alias(self):
        for a in self._api("GET", "/api/v2/firewall/aliases")["data"]:
            if a["name"] == self.name:
                return a
        raise RuntimeError(f"alias {self.name} not found")

    def addresses(self):
        return list(self.alias().get("address") or [])

    def live(self):
        """Entries of the pf table actually loaded in the firewall (not the config)."""
        for t in self._api("GET", "/api/v2/diagnostics/tables")["data"]:
            if t.get("name") == self.name:
                return {str(x) for x in (t.get("entries") or [])}
        return set()

    def _patch(self, addr, det):
        a = self.alias()
        self._api("PATCH", "/api/v2/firewall/alias", {"id": a["id"], "address": addr, "detail": det})

    def _apply_wait(self, want):
        """Apply and wait until the live pf table equals `want`."""
        self._api("POST", "/api/v2/firewall/apply", {})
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
                    self.name, sorted(self.live()), sorted(addr))
        if addr:
            self._patch([], [])          # different ruleset -> real reload ...
            self._apply_wait([])
            self._patch(addr, det)       # ... then the wanted one -> real reload again
            ok = self._apply_wait(addr)
        else:
            self._api("DELETE", "/api/v2/diagnostics/table?" + urllib.parse.urlencode({"id": self.name}))
            ok = self.live() == set()
        log.log(logging.INFO if ok else logging.ERROR, "forced reload %s: live=%s",
                "ok" if ok else "FAILED", sorted(self.live()))
        return ok

    def _current(self):
        a = self.alias()
        addr, det = list(a.get("address") or []), list(a.get("detail") or [])
        return addr, (det + [""] * len(addr))[:len(addr)]

    def kill_states(self, ip):
        """Kill existing pf states whose source or destination IP is `ip`.

        Each filter is first run as GET and every returned state is checked
        client-side; if anything unrelated comes back nothing is deleted. The
        DELETE always carries a filter (an unfiltered/all=true DELETE would
        reset the whole state table). Returns the number of states killed.
        """
        if self.dry_run:
            log.info("[dry-run] would kill pf states of %s", ip)
            return 0

        def involves(s):
            return any(str(s.get(f) or "").split(":")[0] == ip for f in ("source", "destination"))

        killed = 0
        complete = True
        for field in ("source", "destination"):
            for q in ({f"{field}__startswith": f"{ip}:"}, {field: ip}):
                found = self._api("GET", "/api/v2/firewall/states?"
                                  + urllib.parse.urlencode(dict(q, limit=0)))["data"] or []
                if any(not involves(s) for s in found):
                    log.error("kill_states: filter %s returned unrelated states -> skipped (nothing deleted)", q)
                    complete = False
                    continue
                if not found:
                    continue
                gone = self._api("DELETE", "/api/v2/firewall/states", q)["data"] or []
                if any(not involves(s) for s in gone):
                    log.error("kill_states: DELETE %s also hit unrelated states: %s", q, gone)
                    complete = False
                killed += len(gone)
        log.info("killed %d pf state(s) of %s", killed, ip)
        if not complete:
            raise RuntimeError("Firewall state cleanup could not be fully verified")
        return killed

    def add(self, ip, note):
        if self.dry_run:
            log.info("[dry-run] would add %s to %s", ip, self.name)
            return True
        addr, det = self._current()
        if ip in addr and ip in self.live():
            return True
        if ip not in addr:
            addr.append(ip)
            det.append(f"{DETAIL_PREFIX} {note}"[:200])
        self.sync(addr, det)
        ok = ip in self.addresses() and ip in self.live()
        if not ok:
            log.error("verification failed: %s not enforced in %s after add (alias=%s live=%s)",
                      ip, self.name, self.addresses(), sorted(self.live()))
        return ok

    def remove(self, ip):
        if self.dry_run:
            log.info("[dry-run] would remove %s from %s", ip, self.name)
            return True
        addr, det = self._current()
        if ip not in addr and ip not in self.live():
            return True
        if ip in addr:
            i = addr.index(ip)
            addr.pop(i)
            det.pop(i)
        self.sync(addr, det)
        ok = ip not in self.addresses() and ip not in self.live()
        if not ok:
            log.error("verification failed: %s still in %s after remove (alias=%s live=%s)",
                      ip, self.name, self.addresses(), sorted(self.live()))
        return ok


# --------------------------------------------------------------------------- Elasticsearch
class Alerts:
    def __init__(self, secrets):
        self.auth = "Basic " + __import__("base64").b64encode(
            f"{ES_USER}:{secrets[ES_PASSWORD_KEY]}".encode()).decode()
        self.ctx = ssl.create_default_context(cafile=ES_CA)

    def _req(self, method, path, body=None):
        req = urllib.request.Request(f"{ES_URL}/{path}", method=method,
                                     data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Authorization": self.auth, "Content-Type": "application/json"})
        with urllib.request.urlopen(req, context=self.ctx, timeout=30) as r:
            return json.load(r)

    def fetch(self, since_ts):
        # The existing response_reader can search the alias, but PIT searches
        # resolve to restricted backing indices and return 403 with that role.
        q = {
            "size": 200,
            "sort": [{"@timestamp": "asc"}, {"kibana.alert.uuid": "asc"}],
            "query": {"bool": {"filter": [
                {"terms": {"kibana.alert.rule.tags": [TAG_BLOCK, TAG_BLOCK_DST, TAG_ALERT_ONLY]}},
                {"range": {"@timestamp": {"gte": int(since_ts * 1000), "lte": int(now() * 1000),
                                          "format": "epoch_millis"}}},
            ]}},
        }
        while True:
            page = self._req("POST", f"{ALERTS_INDEX}/_search?allow_partial_search_results=false", q)
            if page.get("timed_out"):
                raise RuntimeError("Elastic alert search timed out")
            hits = page["hits"]["hits"]
            for hit in hits:
                yield hit["_id"], {**hit["_source"], "_ndr_alert_index": hit["_index"]}
            if len(hits) < q["size"]:
                break
            cursor = hits[-1]["sort"]
            if cursor == q.get("search_after"):
                raise RuntimeError("Elastic alert search cursor did not advance")
            q["search_after"] = cursor

    def original_events(self, alert):
        """Source documents of an alert (kibana.alert.ancestors -> {index, id})."""
        anc = _get(alert, "kibana.alert.ancestors")
        out = []
        for a in anc if isinstance(anc, list) else []:
            if isinstance(a, dict) and a.get("id") and a.get("index") and a.get("type", "event") == "event":
                try:
                    out.append(self._req("GET", f"{urllib.parse.quote(a['index'])}/_doc/{urllib.parse.quote(a['id'])}")["_source"])
                except urllib.error.HTTPError as e:
                    if e.code != 404:
                        raise
                    log.warning("original alert event no longer available: %s/%s", a["index"], a["id"])
        return out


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
        self.state = State(f"{os.path.splitext(STATE_FILE)[0]}-dryrun.json" if dry_run else STATE_FILE)
        self.pf = PfSense(secrets, dry_run, ALIAS_NAME)
        self.pf_dst = PfSense(secrets, dry_run, ALIAS_DST)
        self.alerts = Alerts(secrets)
        self.mail = Mailer(secrets)
        self.last_live_check = 0.0

    def _event(self, context, status, **details):
        event = {**context, "status": status, "timestamp": now(), "dry_run": self.dry_run, **details}
        if CASES_ENABLED and not self.dry_run:
            self.state.sequence += 1
            event["sequence"] = self.state.sequence
            self.state.events.append(event)
        log.info("response_event %s", json.dumps(event, ensure_ascii=True))

    def _release(self, alias, ip, block, reason):
        del self.state.by_alias[alias][ip]
        for context in block.get("alerts", {}).values():
            self._event(context, "released", reason=reason)
        self.state.save()
        self.mail.send(f"[NDR] {ip} unblocked ({alias})",
                       f"IP {ip} was removed from {alias} at {iso(now())}: {reason}.\n"
                       f"Rule: {block.get('rule')}\nBlocked since: {iso(block['since'])}\n")

    def _clients(self):
        """(alias, client, blocks-dict) for every alias this instance manages."""
        out = [(ALIAS_NAME, self.pf, self.state.by_alias[ALIAS_NAME])]
        if getattr(self, "pf_dst", None) is not None:
            out.append((ALIAS_DST, self.pf_dst, self.state.by_alias[ALIAS_DST]))
        return out

    def reconcile(self):
        """Make aliases and state agree; never leave orphan IPs behind."""
        for alias, pf, blocks in self._clients():
            try:
                real = set(pf.addresses())
            except Exception as e:
                log.error("reconcile: cannot read alias %s: %s", alias, e)
                continue
            reserved = {p["intent"]["ip"] for p in self.state.pending.values()
                        if p.get("intent", {}).get("alias") == alias}
            for ip in sorted(real - set(blocks) - reserved):
                log.warning("reconcile: orphan %s in %s (not in state) -> removing", ip, alias)
                pf.remove(ip)
            for ip, b in list(blocks.items()):
                if b["expires"] <= now():
                    continue  # expiry loop removes it
                if ip not in real and not self.dry_run:
                    log.warning("reconcile: %s in state but not in alias %s -> re-adding until %s",
                                ip, alias, iso(b["expires"]))
                    pf.add(ip, b.get("rule", ""))
        self.state.save()

    def check_enforced(self):
        """Every LIVE_CHECK_SECONDS: honour manual unblocks, then make each live pf table equal its alias."""
        if self.dry_run or now() - self.last_live_check < LIVE_CHECK_SECONDS:
            return
        self.last_live_check = now()
        for alias, pf, blocks in self._clients():
            live, cfg = pf.live(), set(pf.addresses())
            if live != cfg:
                log.warning("enforcement drift on %s: alias=%s live=%s -> resync pf to the alias",
                            alias, sorted(cfg), sorted(live))
                addr, det = pf._current()
                pf.sync(addr, det, force=True)
                live, cfg = pf.live(), set(pf.addresses())
            # An operator's removal is confirmed only after the live table agrees.
            for ip in sorted(set(blocks) - cfg - live):
                self._release(alias, ip, blocks[ip], "manual unblock")

    def expire(self):
        for alias, pf, blocks in self._clients():
            for ip, b in list(blocks.items()):
                if b["expires"] <= now():
                    try:
                        if pf.remove(ip):
                            self._release(alias, ip, b, "TTL expired")
                        else:
                            log.warning("removal of %s from %s still unverified", ip, alias)
                    except (RuntimeError, OSError, ValueError) as e:
                        log.warning("removal of %s from %s failed: %s", ip, alias, type(e).__name__)

    def _context(self, alert_id, alert):
        tags = _get(alert, "kibana.alert.rule.tags") or []
        if isinstance(tags, str):
            tags = [tags]
        alias = ALIAS_DST if TAG_BLOCK_DST in tags else ALIAS_NAME if TAG_BLOCK in tags else None
        return {
            "alert_id": alert_id, "alert_index": alert.get("_ndr_alert_index"),
            "alert_timestamp": _first(_get(alert, "@timestamp")),
            "rule": _first(_get(alert, "kibana.alert.rule.name")) or "Unknown NDR rule",
            "rule_id": _first(_get(alert, "kibana.alert.rule.uuid") or _get(alert, "kibana.alert.rule.rule_id")),
            "policy_rule_id": _first(_get(alert, "kibana.alert.rule.rule_id")),
            "severity": _first(_get(alert, "kibana.alert.severity")),
            "tags": tags, "source_ip": extract_source_ip(alert),
            "destination_ip": extract_destination_ip(alert),
            "alias": alias, "direction": {ALIAS_DST: "destination", ALIAS_NAME: "source"}.get(alias),
        }

    def _finish(self, context, status, **details):
        alert_id = context["alert_id"]
        self._event(context, status, **details)
        self.state.pending.pop(alert_id, None)
        self.state.processed[alert_id] = now()
        self.state.save()

    def _enqueue(self, alert_id, alert, deadline):
        pending = {"alert": alert, "deadline": deadline, "attempts": 0, "next_attempt": 0}
        self.state.pending[alert_id] = pending
        return pending

    def handle(self, alert_id, alert):
        if alert_id in self.state.processed:
            return
        pending = self.state.pending.get(alert_id)
        if pending is None:
            pending = self._enqueue(alert_id, alert, now() + RETRY_WINDOW_SECONDS)
            self.state.save()

        context = self._context(alert_id, alert)
        alias = context["alias"]
        if alias is None:
            self._finish(context, "alert_only", reason="rule only generates an alert")
            self.mail.send(f"[NDR] {context['rule']}: {context['source_ip']} - not blocked",
                           f"Alert id: {alert_id}")
            return

        is_destination = alias == ALIAS_DST
        pf = self.pf_dst if is_destination else self.pf
        blocks = self.state.by_alias[alias]
        intent = pending.get("intent")
        if intent:
            context = intent["context"]
        elif is_destination and not context["destination_ip"] and hasattr(self, "alerts"):
            for event in self.alerts.original_events(alert):
                context["source_ip"] = context["source_ip"] or extract_source_ip(event)
                context["destination_ip"] = extract_destination_ip(event)
                if context["destination_ip"]:
                    break
        ip = context["destination_ip" if is_destination else "source_ip"]
        action, reason = (decide_dst if is_destination else decide)(ip, context["tags"], blocks)
        if action == "alert_only":
            if intent and not pf.remove(intent["ip"]):
                raise RuntimeError("Unverified block could not be cleared")
            self._finish(context, "alert_only", reason=reason)
            self.mail.send(f"[NDR] {context['rule']}: {ip} - not blocked",
                           f"Alert id: {alert_id}\nReason: {reason}")
            return

        reserved = {other["intent"]["ip"] for key, other in self.state.pending.items()
                    if key != alert_id and other.get("intent", {}).get("alias") == alias}
        if ip in reserved:
            raise RuntimeError("Another alert has a pending operation for this IP")
        if action == "block" and len(set(blocks) | reserved) >= MAX_CONCURRENT_BLOCKS:
            if intent:
                raise RuntimeError("Pending firewall operation is waiting for a block slot")
            self._finish(context, "alert_only", reason="all block slots are occupied or reserved")
            return

        if not intent:
            started = now()
            intent = pending["intent"] = {"alias": alias, "ip": ip, "context": context,
                                          "expires": started + BLOCK_TTL_SECONDS, "since": started}
            self.state.save()  # Persist the target and fixed TTL before a firewall write.
        already_live = action == "extend" and (self.dry_run or (ip in pf.addresses() and ip in pf.live()))
        if not already_live and not pf.add(ip, f"{context['rule']} {iso(intent['since'])}"):
            raise RuntimeError("Firewall block could not be verified")
        verified_at = None if self.dry_run else now()

        block = blocks.setdefault(ip, {"since": intent["since"], "expires": intent["expires"]})
        block.update(rule=context["rule"], expires=max(block["expires"], intent["expires"]))
        if is_destination:
            block["infected"] = context["source_ip"]
        if CASES_ENABLED and not self.dry_run:
            block.setdefault("alerts", {})[alert_id] = context
        killed = self._kill_states(pf, ip) if action == "block" else None
        self._finish(context, "simulated" if self.dry_run else "blocked",
                     decision=action, reason=reason, expires_at=iso(block["expires"]),
                     verified_at=verified_at,
                     pf_states_killed=killed,
                     pf_state_cleanup="not_attempted" if action == "extend" or self.dry_run
                     else "failed" if killed is None else "completed")
        suffix = f" (infected host {context['source_ip']})" if is_destination else ""
        verdict = "would block" if self.dry_run else "blocked"
        self.mail.send(f"[NDR] {context['rule']}: {ip} {verdict}{suffix}",
                       f"Alert id: {alert_id}\nAlias: {alias}\nExpires: {iso(block['expires'])}")

    def _kill_states(self, pf, ip):
        try:
            return pf.kill_states(ip)
        except Exception as e:  # Alias enforcement and cleanup have separate outcomes.
            log.error("kill_states %s failed: %s", ip, type(e).__name__)
            return None

    def _attempt(self, alert_id, alert):
        pending = self.state.pending.get(alert_id)
        if pending and pending["next_attempt"] > now():
            return
        try:
            intent = pending.get("intent") if pending else None
            if pending and (now() >= pending["deadline"] or (intent and now() >= intent["expires"])):
                context = intent["context"] if intent else self._context(alert_id, alert)
                if intent:
                    pf = self.pf_dst if intent["alias"] == ALIAS_DST else self.pf
                    # A failed extension may refer to a block owned by another alert.
                    if intent["ip"] not in self.state.by_alias[intent["alias"]] and not pf.remove(intent["ip"]):
                        raise RuntimeError("Expired intent still present in the firewall")
                self._finish(context, "failed", reason="retry window or containment TTL expired")
            else:
                self.handle(alert_id, alert)
        except (RuntimeError, OSError, ValueError, KeyError, TypeError) as e:
            pending = self.state.pending.get(alert_id)
            if pending is None:
                raise
            pending["attempts"] += 1
            retry_in = min(60, 5 * 2 ** min(pending["attempts"] - 1, 4))
            pending["next_attempt"] = now() + retry_in
            log.warning("alert %s attempt %d failed: %s; retry in %ds",
                        alert_id, pending["attempts"], type(e).__name__, retry_in)
            if pending["attempts"] == 1:
                context = pending.get("intent", {}).get("context") or self._context(alert_id, alert)
                self._event(context, "retrying", reason=type(e).__name__)
            self.state.save()

    def baseline(self):
        """First start (no state file): mark existing alerts as processed, act only on new ones."""
        n = 0
        for alert_id, _ in self.alerts.fetch(max(now() - ALERT_LOOKBACK_SECONDS, 0)):
            self.state.processed[alert_id] = now()
            n += 1
        self.state.save()
        log.info("first start: %d existing alerts marked as processed (no action)", n)

    def poll(self):
        started = now()
        initial_count = len(self.state.pending)
        try:
            for alert_id, alert in self.alerts.fetch(max(started - ALERT_LOOKBACK_SECONDS, 0)):
                if alert_id not in self.state.processed and alert_id not in self.state.pending:
                    self._enqueue(alert_id, alert, started + RETRY_WINDOW_SECONDS)
        except (OSError, RuntimeError, ValueError) as e:
            log.warning("alert search failed: %s", type(e).__name__)
        if len(self.state.pending) != initial_count:
            self.state.save()

        # Give expiry and enforcement a turn even during a burst of failed firewall calls.
        stop_at = time.monotonic() + POLL_SECONDS
        ready = sorted(self.state.pending.items(), key=lambda item: item[1]["next_attempt"])
        for alert_id, pending in ready:
            if pending["next_attempt"] > now():
                break
            self._attempt(alert_id, pending["alert"])
            if time.monotonic() >= stop_at:
                break

    def run(self, once=False):
        log.info("ndr-response starting (dry_run=%s, ttl=%ss, max=%s per alias, aliases=%s, poll=%ss)",
                 self.dry_run, BLOCK_TTL_SECONDS, MAX_CONCURRENT_BLOCKS, ",".join(ALIASES), POLL_SECONDS)
        if self.state.migrated:
            log.info("state file migrated to version 2 (blocks per alias)")
        if self.state.fresh:
            self.baseline()
        try:
            self.reconcile()
        except (RuntimeError, OSError, ValueError) as e:
            log.warning("initial firewall reconciliation incomplete: %s", type(e).__name__)
        stop = {"v": False}
        signal.signal(signal.SIGTERM, lambda *_: stop.__setitem__("v", True))
        while not stop["v"]:
            for operation in (self.expire, self.poll, self.check_enforced):
                try:
                    operation()
                except Exception as e:
                    log.error("%s failed: %s: %s", operation.__name__, type(e).__name__, e)
            self.state.prune()
            if CASES_ENABLED and not self.dry_run:
                self.state.acknowledge_events(CASES_ACK_FILE)
            self.state.save()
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
