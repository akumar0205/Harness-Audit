import sqlite3
import unittest
from unittest.mock import patch
from fleet.forward import forward, payload
from fleet.operations import validate_registry


class OperationsTests(unittest.TestCase):
    def test_forward_changes_and_recovery(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        out = []
        alert = {"type":"coverage_degraded", "id":"coverage_degraded:fixture", "last_seen":1}
        for snapshot in [[alert],[dict(alert,last_seen=2)],[dict(alert,status="partial")],[]]:
            forward(db, {"alerts":snapshot}, "json", out.append)
        self.assertEqual([event["transition"] for event in out], ["opened","updated","cleared"])
        with patch.dict("os.environ", {"HARNESS_JIRA_PROJECT":"SOC"}):
            for name in ("jira", "teams", "slack", "sentinel", "splunk", "servicenow", "ocsf"):
                self.assertTrue(payload(name,out[0]))

    def test_reject_bad_registry(self):
        for config in ([], {"default":{"policy":"invalid"}}, {"default":{"policy":"1"*64,"minimum":"latest"}}):
            with self.assertRaises(ValueError):
                validate_registry(config)

    def test_catalog_and_evidence_privacy(self):
        import json
        import os
        from pathlib import Path
        import re
        import tempfile
        from types import SimpleNamespace
        import audit
        from fleet.investigation import PLAYS
        root = Path(os.environ.get("HARNESS_TEST_ROOT",Path(__file__).resolve().parents[1]))
        ids = set(re.findall(r'"([A-Z]+-\d{3})"', (root/"rules.py").read_text() + (root/"audit.py").read_text()))
        self.assertEqual(ids,set(PLAYS))
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory)
            (workspace / ".claude").mkdir()
            (workspace / ".claude/settings.json").write_text(json.dumps(
                {"permissions":{"allow":["Bash(*)","Bash(private-value)","Edit(*)"]}}))
            (workspace / ".mcp.json").write_text(json.dumps(
                {"mcpServers":{"private-service":{"url":"http://private-host.invalid/private-route"}}}))
            args = SimpleNamespace(workspace_only=True,workspace=[workspace],rules=[],config=[])
            report = audit.enrich_report(audit.scan(args, {}), {"account":"demo-alias","unknown":"private-field"})
            audit.write_report(workspace/"test.html",report)
            body = (workspace/"test.html").read_text()
            self.assertIn("Bash, Edit",body)
            self.assertIn("demo-alias",body)
            self.assertIn("Non-loopback",body)
            for marker in ("private-field","private-route","private-value","private-host","private-service"):
                self.assertNotIn(marker,body)
            self.assertNotIn("__SCRIPT_HASH__",body)

    def test_ticket_descriptions(self):
        event = dict(type="high_finding", id="fixture", transition="opened", rule="CDX-001", field="sandbox_mode",
                     target="workspace-write", observed=["danger-full-access"], link="/#finding/fixture")
        with patch.dict("os.environ",{"HARNESS_JIRA_PROJECT":"SOC","HARNESS_DASHBOARD_ORIGIN":"https://fleet.example.test"}):
            for destination in ("jira","servicenow"):
                ticket = str(payload(destination,event))
                for token in ("workspace-write","danger-full-access","sandbox_mode","https://fleet.example.test/#finding/fixture"):
                    self.assertIn(token,ticket)
