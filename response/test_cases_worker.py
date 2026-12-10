"""Exercise the response outbox and Kibana request contract without external services."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import uuid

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
            case_id = str(uuid.uuid5(uuid.NAMESPACE_URL, str(len(self.cases) + 1)))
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
        self.assertIn("Direction: `source`", self.api.notes[next(iter(self.api.cases))][0]["comment"])
        self.assertIn("Direction: `destination`", list(self.api.notes.values())[1][0]["comment"])
        self.assertIn("Unblock verified", self.api.notes[next(iter(self.api.cases))][1]["comment"])
        self.assertIn("Investigation only", list(self.api.notes.values())[2][0]["comment"])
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
        self.assertEqual(len(self.api.alerts[next(iter(self.api.cases))]), 1)
        self.assertEqual(len(self.api.notes[next(iter(self.api.cases))]), 1)
        self.assertEqual(json.loads(self.ack.read_text(encoding="utf-8"))["sequence"], 1)

    def test_duplicate_comment_on_later_page_is_reused(self):
        self.rr.handle("paged", alert("192.168.217.129", None, ONLY))
        self.sync()
        self.api.notes[next(iter(self.api.cases))][0:0] = [{"comment": "manual note"}] * 120
        self.ack.unlink()
        self.assertEqual(self.sync(), 1)
        self.assertEqual(len(self.api.notes[next(iter(self.api.cases))]), 121)


class EndpointCaseResults(unittest.TestCase):
    def test_retry_after_kibana_commits_endpoint_result(self):
        api = CaseAPI()
        case_id = "1f928a47-35cf-450e-bbc8-c12d0ba38853"
        action_id = "b5174536-99fc-45b1-a55a-c2c0f4b8056f"
        api.cases[case_id] = {"id": case_id}
        api.notes[case_id] = []
        report = {
            "case_id": case_id,
            "action_id": action_id,
            "action": "QuarantineFile",
            "endpoint": "SANDBOX",
            "timestamp": "2026-12-08T00:00:00Z",
            "target": "sample.txt",
            "file_acl": "private fixture",
            "status": "preview",
        }
        with self.assertRaises(ValueError):
            api.deliver_endpoint_result(report)
        report["status"] = "verified"
        report["endpoint"] = "unknown"
        with self.assertRaises(ValueError):
            api.deliver_endpoint_result(report)
        report["endpoint"] = "victim"
        api.fail_after = "comment"
        with self.assertRaises(TimeoutError):
            api.deliver_endpoint_result(report)
        self.assertEqual(api.deliver_endpoint_result(report), case_id)
        self.assertEqual(len(api.notes[case_id]), 1)
        note = api.notes[case_id][0]["comment"]
        self.assertIn(f"<!-- ndr-endpoint:{action_id} -->", note)
        self.assertIn("sample.txt", note)
        self.assertIn("Endpoint: `victim`", note)
        self.assertNotIn("private fixture", note)
        report.update(action_id="61209957-1c97-4f83-826a-d298f4c00826", endpoint="SANDBOX")
        self.assertEqual(api.deliver_endpoint_result(report), case_id)
        self.assertIn("Endpoint: `SANDBOX`", api.notes[case_id][1]["comment"])

class ResponseWorkflowTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.policy = self.folder / "policy.toml"
        template = Path(cases.__file__).with_name("response-policy.toml").read_text(encoding="utf-8")
        self.policy.write_text(template + """
[assets.victim-2]
observed_ip = "192.168.217.133"
ssh_host = "192.168.217.133"
ssh_user = "ubuntu"
interface = "ens33"
actions = ["Isolate"]
""", encoding="utf-8")
        self.database = self.folder / "workflow.db"
        self.flow = cases.ResponseWorkflow(self.database, self.policy, self.folder)
        self.event = {
            "alert_id": "test-c2", "alert_timestamp": "2026-12-08T00:00:00Z", "sequence": 1,
            "rule": "C2", "source_ip": "192.168.217.133", "destination_ip": "192.168.85.136",
            "policy_rule_id": "ndr-c2-beaconing", "direction": "destination", "severity": "high",
            "status": "blocked",
        }
        self.event["timestamp"] = cases.parse_timestamp(self.event["alert_timestamp"])
        self.clock = self.event["timestamp"] + 1
        self.state = self.folder / "state.json"
        self.ack = self.folder / "ack.json"

    def test_shared_c2_policy_and_lan_policy(self):
        with patch.object(cases.time, "time", return_value=self.clock):
            first, _ = self.flow.plan({**self.event, "source_ip": "192.168.217.129"})
            second, _ = self.flow.plan(self.event)
            self.assertEqual((first["action"], first["target"]), ("Isolate", "lan0"))
            self.assertEqual((second["action"], second["target"]), ("Isolate", "ens33"))
            self.assertNotEqual(first["action_id"], second["action_id"])
            self.assertIsNone(self.flow.plan({**self.event, "status": "retrying"})[0])
            windows, _ = self.flow.plan({**self.event, "source_ip": "192.168.217.130"})
            self.assertEqual((windows["asset_id"], windows["action"], windows["target"], windows["ssh_user"]),
                             ("sandbox", "Isolate", "sandbox-lan", "ndr-response"))
            self.assertIsNone(self.flow.plan({**self.event, "source_ip": "192.168.217.199"})[0])
            self.assertIsNone(self.flow.plan({**self.event, "dry_run": True})[0])
            lan, _ = self.flow.plan({**self.event, "policy_rule_id": "ndr-port-scan-internal",
                                     "source_ip": "192.168.217.132", "status": "alert_only"})
            self.assertEqual((lan["asset_id"], lan["action"], lan["target"]),
                             ("victim", "BlockPeerIP", "192.168.217.132"))
        with patch.object(cases.time, "time", return_value=self.clock + 180):
            self.assertIsNone(self.flow.plan(self.event)[0])

    def test_containment_and_release_are_saved_while_kibana_is_offline(self):
        self.state.write_text(json.dumps({"stream": "test", "events": [self.event]}), encoding="utf-8")
        api = CaseAPI()
        api.offline = True
        with patch.object(cases.time, "time", return_value=self.clock):
            self.flow.stage(self.state, self.ack)
            self.ack.unlink()  # A crash after the database commit can replay the source event.
            self.flow.stage(self.state, self.ack)
            task, _ = self.flow.plan(self.event)
            isolate = {"case_id": task["incident_id"], "action_id": task["action_id"], "action": "Isolate",
                       "endpoint": "victim-2", "target": "ens33", "status": "verified",
                       "timestamp": self.event["alert_timestamp"]}
            with patch.object(self.flow, "exchange", return_value=[isolate]) as exchange:
                self.flow.advance()
                exchange.assert_called_once_with(task, "start")
            with self.assertRaises(TimeoutError):
                self.flow.publish(api)
        self.assertEqual(json.loads(self.ack.read_text(encoding="utf-8"))["sequence"], 1)
        flow = cases.ResponseWorkflow(self.database, self.policy, self.folder)
        release = {**isolate, "action_id": str(uuid.uuid5(uuid.UUID(task["action_id"]), "release")),
                   "action": "Release"}
        with patch.object(cases.time, "time", return_value=self.clock + 181):
            with patch.object(flow, "exchange", return_value=[isolate, release]) as exchange:
                flow.advance()
                exchange.assert_called_once()
                self.assertEqual(exchange.call_args.args[1], "status")
        api.offline = False
        api.fail_after = "comment"
        with self.assertRaises(TimeoutError):
            flow.publish(api)
        flow.publish(api)
        flow.publish(api)
        notes, = api.notes.values()
        self.assertEqual(len(notes), 3)
        self.assertIn("c2: Isolate queued for victim-2", notes[0]["comment"])
        self.assertIn("Isolate \u2014 verified", notes[1]["comment"])
        self.assertIn("Release \u2014 verified", notes[2]["comment"])

    def test_plan_mode_records_decision_without_dispatch(self):
        self.state.write_text(json.dumps({"stream": "test", "events": [self.event]}), encoding="utf-8")
        api = CaseAPI()
        with patch.object(cases.time, "time", return_value=self.clock):
            self.flow.stage(self.state, self.ack, mode="plan")
            with patch.object(self.flow, "exchange") as exchange:
                self.flow.advance(allow_start=False)
                exchange.assert_not_called()
        self.flow.publish(api)
        notes, = api.notes.values()
        self.assertIn("c2: Isolate planned for victim-2 (plan)", notes[0]["comment"])

    def test_ssh_request_includes_the_stable_release_id(self):
        with patch.object(cases.time, "time", return_value=self.clock):
            task, _ = self.flow.plan({**self.event, "source_ip": "192.168.217.130"})
        result = cases.subprocess.CompletedProcess([], 0, stdout='{"reports":[]}')
        with patch.object(cases.subprocess, "run", return_value=result) as command:
            self.assertEqual(self.flow.exchange(task, "start"), [])
        self.assertEqual(command.call_args.args[0][-2:], ["ndr-response@192.168.217.130", "ndr-response"])
        request = json.loads(command.call_args.kwargs["input"])
        self.assertEqual(request["release_id"], str(uuid.uuid5(uuid.UUID(task["action_id"]), "release")))
        self.assertEqual(request["target"], "sandbox-lan")


if __name__ == "__main__":
    unittest.main()
