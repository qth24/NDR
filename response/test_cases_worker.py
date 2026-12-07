"""Exercise the response outbox and Kibana request contract without external services."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import cases_worker as cases
import response as r
from test_response import AUTO, DST, ONLY, FakeAlerts, FakePfDst, alert, responder


class CaseAPI(cases.KibanaCases):
    def __init__(self):
        self.cases = {}
        self.notes = {}
        self.alerts = {}
        self.fail_after = None
        self.offline = False

    def request(self, method, path, body=None, **query):
        if self.offline:
            raise TimeoutError("Kibana unavailable")
        if path == "/api/cases/_find" and method == "GET":
            found = [c for c in self.cases.values() if query["tags"] in c["tags"]]
            return {"total": len(found), "cases": found}
        if path == "/api/cases" and method == "POST":
            case_id = str(len(self.cases) + 1)
            case = {**body, "id": case_id, "created_at": "2026-11-22T00:00:02Z"}
            self.cases[case_id] = case
            self.notes[case_id], self.alerts[case_id] = [], []
            self.maybe_timeout("case")
            return case
        case_id, endpoint = path.removeprefix("/api/cases/").split("/", 1)
        if endpoint == "comments/_find" and method == "GET":
            notes = self.notes[case_id]
            size = query["perPage"]
            start = (query["page"] - 1) * size
            return {"total": len(notes), "comments": notes[start:start + size]}
        if endpoint == "alerts" and method == "GET":
            return self.alerts[case_id]
        if endpoint == "comments" and method == "POST":
            if body["type"] == "alert":
                self.alerts[case_id].append({"id": body["alertId"], "index": body["index"]})
                self.maybe_timeout("attachment")
            else:
                self.notes[case_id].append(body)
                self.maybe_timeout("comment")
            return self.cases[case_id]
        raise AssertionError(f"Unexpected request {method} {path}")

    def maybe_timeout(self, operation):
        if self.fail_after == operation:
            self.fail_after = None
            raise TimeoutError(f"lost response after {operation} commit")


class ResponseCasesIntegration(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.rr = responder({}, [], [], directory.name)
        self.rr.pf = FakePfDst()
        self.rr.pf_dst = FakePfDst()
        self.state = Path(self.rr.state.path)
        self.ack = self.state.with_name("ack.json")
        self.api = CaseAPI()
        self.clock = cases.parse_timestamp("2026-11-22T00:00:01Z")
        self.addCleanup(patch.stopall)
        patch.object(r, "CASES_ENABLED", True).start()
        patch.object(r, "now", lambda: self.clock).start()

    def sync(self):
        return cases.sync_events(self.api, self.state, self.ack)

    def test_both_aliases_and_triage_delivered_after_kibana_outage(self):
        wan = "192.168.85.136"
        victim = "192.168.217.129"
        self.rr.alerts = FakeAlerts([
            ("source", {**alert(wan, None, AUTO, "WAN alert"), "_ndr_alert_index": "alerts-000001"}),
            ("destination", {**alert(victim, wan, DST), "_ndr_alert_index": "alerts-000001"}),
            ("investigate", alert(victim, None, ONLY, "Internal alert")),
        ])
        self.rr.poll()
        self.assertEqual(self.rr.pf.live(), {wan})
        self.assertEqual(self.rr.pf_dst.live(), {wan})
        self.api.offline = True
        with self.assertRaises(TimeoutError):
            self.sync()
        self.assertFalse(self.ack.exists())
        self.clock += r.BLOCK_TTL_SECONDS
        self.rr.expire()
        self.assertFalse(self.rr.pf.live() or self.rr.pf_dst.live())
        self.api.offline = False
        with self.assertLogs("ndr-cases", "INFO") as logs:
            self.assertEqual(self.sync(), 5)
        self.assertIn("alert_to_case_s=2.0 alert_to_verified_block_s=1.0", logs.output[0])
        self.assertEqual(self.sync(), 0)
        self.assertEqual(len(self.api.cases), 3)
        self.assertEqual([len(items) for items in self.api.alerts.values()], [1, 1, 0])
        self.assertIn("Direction: `source`", self.api.notes["1"][0]["comment"])
        self.assertIn("Direction: `destination`", self.api.notes["2"][0]["comment"])
        self.assertIn("Unblock verified", self.api.notes["1"][1]["comment"])
        self.assertIn("Investigation only", self.api.notes["3"][0]["comment"])
        self.rr.state.acknowledge_events(self.ack)
        self.assertEqual(self.rr.state.events, [])

    def test_recovery_after_lost_create_attachment_and_comment_responses(self):
        original = alert("192.168.217.129", None, ONLY)
        self.rr.handle("once", {**original, "_ndr_alert_index": "alerts-000001"})
        for operation in ("case", "attachment", "comment"):
            self.api.fail_after = operation
            with self.assertRaises(TimeoutError):
                self.sync()
            self.assertFalse(self.ack.exists())
        self.assertEqual(self.sync(), 1)
        self.assertEqual(len(self.api.cases), 1)
        self.assertEqual(len(self.api.alerts["1"]), 1)
        self.assertEqual(len(self.api.notes["1"]), 1)
        self.assertEqual(json.loads(self.ack.read_text(encoding="utf-8"))["sequence"], 1)

    def test_duplicate_comment_on_later_page_is_reused(self):
        self.rr.handle("paged", alert("192.168.217.129", None, ONLY))
        self.sync()
        self.api.notes["1"][0:0] = [{"comment": "manual note"}] * 120
        self.ack.unlink()
        self.assertEqual(self.sync(), 1)
        self.assertEqual(len(self.api.notes["1"]), 121)


if __name__ == "__main__":
    unittest.main()
