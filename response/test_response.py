#!/usr/bin/env python3
"""Unit tests for the NDR response policy (no pfSense / Elasticsearch needed)."""
import copy
import os
import sys
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import response as r  # noqa: E402

AUTO = [r.TAG_BLOCK]
ONLY = [r.TAG_ALERT_ONLY]


class Policy(unittest.TestCase):
    def test_blocks_kali_wan(self):
        self.assertEqual(r.decide("192.168.85.136", AUTO, [])[0], "block")

    def test_never_blocks_whitelist(self):
        for ip in ["192.168.85.1", "192.168.85.2", "192.168.85.87", "192.168.230.131",
                   "192.168.230.130", "192.168.217.129", "192.168.217.130"]:
            with self.subTest(ip=ip):
                self.assertEqual(r.decide(ip, AUTO, [])[0], "alert_only")

    def test_never_blocks_lan_mgmt_local(self):
        for ip in ["192.168.217.132", "192.168.217.50", "192.168.230.1", "192.168.230.99",
                   "127.0.0.1", "169.254.1.1", "fe80::1", "::1"]:
            with self.subTest(ip=ip):
                self.assertEqual(r.decide(ip, AUTO, [])[0], "alert_only")

    def test_outside_wan_not_blocked(self):
        self.assertEqual(r.decide("8.8.8.8", AUTO, [])[0], "alert_only")
        self.assertEqual(r.decide("10.0.0.5", AUTO, [])[0], "alert_only")

    def test_alert_only_tag(self):
        self.assertEqual(r.decide("192.168.85.136", ONLY, [])[0], "alert_only")

    def test_limit_of_5(self):
        cur = [f"192.168.85.{i}" for i in range(140, 145)]
        self.assertEqual(len(cur), 5)
        self.assertEqual(r.decide("192.168.85.136", AUTO, cur)[0], "alert_only")
        self.assertEqual(r.decide("192.168.85.136", AUTO, cur[:4])[0], "block")

    def test_already_blocked_extends(self):
        self.assertEqual(r.decide("192.168.85.136", AUTO, ["192.168.85.136"])[0], "extend")

    def test_bad_or_missing_ip(self):
        self.assertEqual(r.decide(None, AUTO, [])[0], "alert_only")
        self.assertEqual(r.decide("not-an-ip", AUTO, [])[0], "alert_only")


class Extract(unittest.TestCase):
    def test_threshold_terms(self):
        a = {"kibana.alert.threshold_result": {"terms": [{"field": "source.ip", "value": "192.168.85.136"}]}}
        self.assertEqual(r.extract_source_ip(a), "192.168.85.136")

    def test_flat_source_ip(self):
        self.assertEqual(r.extract_source_ip({"source.ip": "192.168.85.136"}), "192.168.85.136")

    def test_nested_source_ip(self):
        self.assertEqual(r.extract_source_ip({"source": {"ip": "192.168.85.136"}}), "192.168.85.136")

    def test_zeek_notice_src(self):
        self.assertEqual(r.extract_source_ip({"zeek": {"notice": {"src": "192.168.230.131"}}}), "192.168.230.131")

    def test_none(self):
        self.assertIsNone(r.extract_source_ip({"foo": 1}))


class FakePf:
    def __init__(self, alias, live):
        self.a, self.l, self.synced = list(alias), set(live), None
    def live(self): return set(self.l)
    def addresses(self): return list(self.a)
    def _current(self): return list(self.a), [""] * len(self.a)
    def sync(self, addr, det, force=False):
        self.synced = list(addr); self.l = set(addr); return True


class FakeMail:
    def __init__(self): self.sent = []
    def send(self, subj, body): self.sent.append(subj)


def responder(blocks, alias, live, tmpdir):
    rr = r.Responder.__new__(r.Responder)
    rr.dry_run = False
    rr.state = r.State(os.path.join(tmpdir, "state.json"))
    rr.state.blocks = blocks
    rr.pf, rr.mail, rr.last_live_check = FakePf(alias, live), FakeMail(), 0.0
    return rr


class Enforcement(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.tmp = tempfile.mkdtemp()
        self.blk = lambda: {"192.168.85.136": {"expires": r.now() + 300, "since": r.now(), "rule": "x"}}

    def test_manual_unblock_from_alias_is_respected(self):
        rr = responder(self.blk(), alias=[], live=["192.168.85.136"], tmpdir=self.tmp)
        rr.check_enforced()
        self.assertEqual(rr.state.blocks, {})          # forgotten, not re-added
        self.assertEqual(rr.pf.live(), set())          # pf follows the alias
        self.assertTrue(rr.mail.sent)

    def test_pf_only_drift_is_healed(self):
        rr = responder(self.blk(), alias=["192.168.85.136"], live=[], tmpdir=self.tmp)
        rr.check_enforced()
        self.assertIn("192.168.85.136", rr.state.blocks)
        self.assertEqual(rr.pf.synced, ["192.168.85.136"])

    def test_in_sync_does_nothing(self):
        rr = responder(self.blk(), alias=["192.168.85.136"], live=["192.168.85.136"], tmpdir=self.tmp)
        rr.check_enforced()
        self.assertIsNone(rr.pf.synced)


# ----------------------------------------------------------------------------- phase 6
DST = [r.TAG_BLOCK_DST]


class DstPolicy(unittest.TestCase):
    def test_blocks_kali_destination(self):
        self.assertEqual(r.decide_dst("192.168.85.136", DST, [])[0], "block")

    def test_never_blocks_whitelisted_destinations(self):
        for ip in ["192.168.85.1", "192.168.85.2", "192.168.85.87", "192.168.217.2"]:
            with self.subTest(ip=ip):
                self.assertEqual(r.decide_dst(ip, DST, [])[0], "alert_only")

    def test_never_blocks_lan_mgmt_loopback_destinations(self):
        for ip in ["192.168.217.129", "192.168.217.50", "192.168.230.1", "192.168.230.131",
                   "192.168.230.2", "127.0.0.1", "127.1.2.3", "::1", "fe80::1", "169.254.9.9", "0.0.0.0"]:
            with self.subTest(ip=ip):
                self.assertEqual(r.decide_dst(ip, DST, [])[0], "alert_only")

    def test_destination_outside_lab_wan_not_blocked(self):
        for ip in ["8.8.8.8", "185.125.190.123", "10.0.0.5", "192.168.86.10"]:
            with self.subTest(ip=ip):
                self.assertEqual(r.decide_dst(ip, DST, [])[0], "alert_only")

    def test_missing_or_bad_destination(self):
        self.assertEqual(r.decide_dst(None, DST, [])[0], "alert_only")
        self.assertEqual(r.decide_dst("", DST, [])[0], "alert_only")
        self.assertEqual(r.decide_dst("not-an-ip", DST, [])[0], "alert_only")

    def test_needs_dst_tag(self):
        self.assertEqual(r.decide_dst("192.168.85.136", AUTO, [])[0], "alert_only")
        self.assertEqual(r.decide_dst("192.168.85.136", ONLY, [])[0], "alert_only")

    def test_already_blocked_extends(self):
        self.assertEqual(r.decide_dst("192.168.85.136", DST, ["192.168.85.136"])[0], "extend")

    def test_limit_of_5_per_alias(self):
        full = [f"192.168.85.{i}" for i in range(140, 145)]
        self.assertEqual(r.decide_dst("192.168.85.136", DST, full)[0], "alert_only")
        self.assertEqual(r.decide_dst("192.168.85.136", DST, full[:4])[0], "block")
        # a full blocked_ips does not limit blocked_dst_ips and vice versa
        self.assertEqual(r.decide("192.168.85.136", AUTO, [])[0], "block")
        self.assertEqual(r.decide_dst("192.168.85.150", DST, [])[0], "block")


class ExtractDst(unittest.TestCase):
    def test_flat_and_nested(self):
        self.assertEqual(r.extract_destination_ip({"destination.ip": "192.168.85.136"}), "192.168.85.136")
        self.assertEqual(r.extract_destination_ip({"destination": {"ip": "192.168.85.136"}}), "192.168.85.136")

    def test_zeek_notice_dst(self):
        self.assertEqual(r.extract_destination_ip({"zeek": {"notice": {"dst": "192.168.85.136"}}}), "192.168.85.136")

    def test_none(self):
        self.assertIsNone(r.extract_destination_ip({"source": {"ip": "192.168.217.129"}}))


class FakePfDst(FakePf):
    def __init__(self, alias=(), live=()):
        super().__init__(alias, live)
        self.added, self.killed = [], []
    def add(self, ip, note):
        self.added.append(ip); self.a.append(ip); self.l.add(ip); return True
    def remove(self, ip):
        self.a.remove(ip); self.l.discard(ip); return True
    def kill_states(self, ip):
        self.killed.append(ip); return 2


def alert(src, dst, tags=DST, rule="NDR - C2 beaconing"):
    a = {"@timestamp": "2026-11-22T00:00:00Z",
         "kibana.alert.rule.name": rule, "kibana.alert.rule.tags": list(tags), "source.ip": src}
    if dst is not None:
        a["destination.ip"] = dst
    return a


class DstHandling(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.tmp = tempfile.mkdtemp()
        self.rr = responder({}, alias=[], live=[], tmpdir=self.tmp)
        self.rr.pf_dst = FakePfDst()

    def test_blocks_destination_not_infected_host(self):
        self.rr.handle("a1", alert("192.168.217.129", "192.168.85.136"))
        self.assertEqual(self.rr.pf_dst.added, ["192.168.85.136"])
        self.assertEqual(self.rr.pf_dst.killed, ["192.168.85.136"])
        self.assertEqual(self.rr.pf.a, [])                       # blocked_ips untouched
        b = self.rr.state.by_alias[r.ALIAS_DST]["192.168.85.136"]
        self.assertEqual(b["infected"], "192.168.217.129")
        self.assertIn("infected host 192.168.217.129", self.rr.mail.sent[-1])

    def test_missing_destination_never_blocks(self):
        self.rr.handle("a2", alert("192.168.217.129", None))
        self.assertEqual(self.rr.pf_dst.added, [])
        self.assertEqual(self.rr.pf.a, [])
        self.assertEqual(self.rr.state.by_alias[r.ALIAS_DST], {})

    def test_whitelisted_destination_alert_only(self):
        self.rr.handle("a3", alert("192.168.217.129", "192.168.85.1"))
        self.assertEqual(self.rr.pf_dst.added, [])
        self.assertIn("not blocked", self.rr.mail.sent[-1])

    def test_duplicate_extends_only(self):
        self.rr.handle("a4", alert("192.168.217.129", "192.168.85.136"))
        first = self.rr.state.by_alias[r.ALIAS_DST]["192.168.85.136"]["expires"]
        self.rr.handle("a5", alert("192.168.217.129", "192.168.85.136"))
        self.assertEqual(self.rr.pf_dst.added, ["192.168.85.136"])
        self.assertGreaterEqual(self.rr.state.by_alias[r.ALIAS_DST]["192.168.85.136"]["expires"], first)

    def test_expire_removes_from_dst_alias(self):
        self.rr.handle("a6", alert("192.168.217.129", "192.168.85.136"))
        self.rr.state.by_alias[r.ALIAS_DST]["192.168.85.136"]["expires"] = r.now() - 1
        self.rr.expire()
        self.assertEqual(self.rr.pf_dst.a, [])
        self.assertEqual(self.rr.state.by_alias[r.ALIAS_DST], {})


class StateMigration(unittest.TestCase):
    def test_migrates_phase5_state(self):
        import json, tempfile
        p = os.path.join(tempfile.mkdtemp(), "state.json")
        old = {"blocks": {"192.168.85.136": {"expires": 1, "since": 0, "rule": "x"}}, "processed": {"id1": 5}}
        with open(p, "w") as f:
            json.dump(old, f)
        st = r.State(p)
        self.assertTrue(st.migrated)
        self.assertEqual(st.by_alias[r.ALIAS_NAME], old["blocks"])
        self.assertEqual(st.by_alias[r.ALIAS_DST], {})
        self.assertEqual(st.blocks, old["blocks"])
        self.assertEqual(st.processed, {"id1": 5})
        st.save()
        with open(p) as f:
            new = json.load(f)
        self.assertEqual(new["version"], 2)
        self.assertEqual(set(new["blocks"]), {r.ALIAS_NAME, r.ALIAS_DST})
        self.assertFalse(r.State(p).migrated)

    def test_empty_phase5_state(self):
        self.assertEqual(r.migrate_state({"blocks": {}, "processed": {}}), {r.ALIAS_NAME: {}, r.ALIAS_DST: {}})


class AlertSearch(unittest.TestCase):
    def test_pages_with_equal_timestamps_and_stable_tiebreaker(self):
        requests = []
        timestamp = "2026-12-08T00:00:00Z"
        hits = [{"_id": f"alert-{i}", "_index": "alerts-index", "_source": {"@timestamp": timestamp},
                 "sort": [timestamp, i]} for i in range(450)]

        def request(method, path, body=None):
            requests.append((method, path, copy.deepcopy(body)))
            start = body["search_after"][1] + 1 if "search_after" in body else 0
            return {"hits": {"hits": hits[start:start + body["size"]]}}

        es = r.Alerts.__new__(r.Alerts)
        es._req = request
        alerts = list(es.fetch(1))
        self.assertEqual([key for key, _ in alerts], [item["_id"] for item in hits])
        self.assertEqual(alerts[-1][1]["_ndr_alert_index"], "alerts-index")
        self.assertTrue(all(call[1].startswith(r.ALERTS_INDEX + "/_search") for call in requests))
        self.assertEqual(requests[0][2]["sort"], [{"@timestamp": "asc"}, {"kibana.alert.uuid": "asc"}])
        self.assertEqual(requests[1][2]["search_after"], [timestamp, 199])
        self.assertEqual(requests[2][2]["search_after"], [timestamp, 399])
        self.assertEqual(requests[0][2]["query"], requests[2][2]["query"])

    def test_reports_timeout_without_treating_results_as_complete(self):
        es = r.Alerts.__new__(r.Alerts)
        with patch.object(es, "_req", return_value={"timed_out": True}):
            with self.assertRaisesRegex(RuntimeError, "timed out"):
                list(es.fetch(1))


class FakeAlerts:
    def __init__(self, records):
        self.records = records

    def fetch(self, _since):
        return self.records


class RetryAndEvents(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.rr = responder({}, [], [], tmp.name)
        self.rr.pf = FakePfDst()
        self.rr.pf_dst = FakePfDst()
        self.clock = 1000
        self.addCleanup(patch.stopall)
        patch.object(r, "CASES_ENABLED", True).start()
        patch.object(r, "now", lambda: self.clock).start()

    def test_retry_survives_restart_and_does_not_advance_expiry(self):
        target = "192.168.85.136"
        self.rr.alerts = FakeAlerts([("retry", alert(target, None, AUTO)),
                                     ("triage", alert("192.168.217.132", None, ONLY))])
        original_add = self.rr.pf.add

        def partial_write(ip, note):
            original_add(ip, note)
            raise TimeoutError("simulated timeout after commit")

        with patch.object(self.rr.pf, "add", side_effect=partial_write):
            self.rr.poll()
        self.assertNotIn("retry", self.rr.state.processed)
        self.assertIn("triage", self.rr.state.processed)
        self.rr.state = r.State(self.rr.state.path)
        self.rr.reconcile()
        self.assertIn(target, self.rr.pf.live())
        fixed_expiry = self.rr.state.pending["retry"]["intent"]["expires"]
        # A real client reads existing alias and live tables before applying a second write.
        client = self.rr.pf
        client.dry_run, client.name = False, r.ALIAS_NAME
        client.add = r.PfSense.add.__get__(client)
        self.clock += 10
        self.rr.poll()
        self.rr.poll()
        self.assertEqual(client.added, [target])
        self.assertIn("retry", self.rr.state.processed)
        self.assertFalse(self.rr.state.pending)
        self.assertEqual(self.rr.state.blocks[target]["expires"], fixed_expiry)
        self.assertEqual([e["status"] for e in self.rr.state.events], ["retrying", "alert_only", "blocked"])

    def test_failed_verification_retries_after_alert_leaves_search(self):
        target = "192.168.85.136"
        self.rr.alerts = FakeAlerts([("a", alert(target, None, AUTO))])
        with patch.object(self.rr.pf, "add", return_value=False):
            self.rr.poll()
        self.assertNotIn("a", self.rr.state.processed)
        self.rr.alerts.records = []
        self.clock += 5
        self.rr.poll()
        self.assertEqual(self.rr.state.events[-1]["status"], "blocked")
        self.assertEqual(self.rr.state.blocks[target]["expires"], 1000 + r.BLOCK_TTL_SECONDS)

    def test_poll_persists_unhandled_alerts_when_work_exceeds_cycle_budget(self):
        rr = self.rr
        rule = alert("192.168.217.132", None, ONLY)
        rr.alerts = FakeAlerts([("first", rule), ("queued", rule)])
        with patch.object(r.time, "monotonic", side_effect=[0, r.POLL_SECONDS + 1]):
            rr.poll()
        self.assertIn("first", rr.state.processed)
        rr.state = r.State(rr.state.path)
        self.assertIn("queued", rr.state.pending)
        rr.alerts.records = []
        rr.poll()
        self.assertIn("queued", rr.state.processed)

    def test_poll_keeps_first_page_if_a_later_page_fails(self):
        rr = self.rr
        rule = alert("192.168.217.132", None, ONLY)

        def interrupted_search(_since):
            yield "earlier-page", rule
            raise TimeoutError

        rr.alerts = FakeAlerts([])
        rr.alerts.fetch = interrupted_search
        rr.poll()
        self.assertIn("earlier-page", rr.state.processed)

    def test_expired_partial_apply_is_cleaned_up(self):
        target = "192.168.85.136"
        original_add = self.rr.pf.add
        self.rr.alerts = FakeAlerts([("a", alert(target, None, AUTO))])

        def unverified(ip, note):
            original_add(ip, note)
            return False

        with patch.object(self.rr.pf, "add", side_effect=unverified):
            self.rr.poll()
        self.clock += r.BLOCK_TTL_SECONDS
        self.rr.poll()
        self.assertNotIn(target, self.rr.pf.live())
        self.assertEqual(self.rr.state.events[-1]["status"], "failed")

    def test_release_event_records_each_alert_and_only_after_verified_removal(self):
        target = "192.168.85.136"
        rr = self.rr
        rr.handle("first", alert("192.168.217.129", target))
        rr.handle("second", alert("192.168.217.129", target))
        self.clock += r.BLOCK_TTL_SECONDS
        with patch.object(rr.pf_dst, "remove", return_value=False):
            rr.expire()
        self.assertEqual([e["status"] for e in rr.state.events], ["blocked", "blocked"])
        rr.expire()
        release = [e for e in rr.state.events if e["status"] == "released"]
        self.assertEqual([e["alert_id"] for e in release], ["first", "second"])
        self.assertTrue(all(e["direction"] == "destination" for e in release))

    def test_dry_run_logs_without_queuing_case(self):
        self.rr.dry_run = True
        self.rr.handle("example", alert("192.168.217.132", None, ONLY))
        self.assertFalse(self.rr.state.events)

    def test_only_acks_current_stream_and_retains_later_events(self):
        rr = self.rr
        rr.handle("a1", alert("192.168.217.132", None, ONLY))
        rr.handle("a2", alert("192.168.217.132", None, ONLY))
        ack = Path(rr.state.path).with_name("ack.json")
        r.write_json(ack, {"stream": "different", "sequence": 2})
        rr.state.acknowledge_events(ack)
        self.assertEqual(len(rr.state.events), 2)
        r.write_json(ack, {"stream": rr.state.stream, "sequence": 1})
        rr.state.acknowledge_events(ack)
        self.assertEqual([e["alert_id"] for e in rr.state.events], ["a2"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
