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
