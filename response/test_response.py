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


if __name__ == "__main__":
    unittest.main(verbosity=2)
