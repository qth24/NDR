#!/usr/bin/env python3
"""Unit tests for the NDR response policy (no pfSense / Elasticsearch needed)."""
import os
import sys
import unittest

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


if __name__ == "__main__":
    unittest.main(verbosity=2)
