import copy
import hashlib
import io
import json
import os
from pathlib import Path
import secrets
import tempfile
import types
import unittest
from unittest.mock import patch
from urllib.parse import quote_plus
import uuid

from audit import Source, discover
from collector import fleet_report, origin
from fleet.coverage import reconcile, reconcile_observed
from fleet.protocol import digest, packed, validate
from fleet.server import App
from fleet.store import MIGRATIONS, Store

ROOT = Path(os.environ.get("HARNESS_TEST_ROOT", Path(__file__).resolve().parents[1]))


class FleetTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        database = os.getenv("HARNESS_TEST_POSTGRES") or str(Path(directory.name) / "db")
        self.store = Store(database)
        self.store.migrate()
        self.secret = secrets.token_urlsafe(32)
        self.host = "https://audit.example.test"
        self.admin_email = "admin@example.test"
        self.app = App(self.store, secret=self.secret, public_origin=self.host, admins=[self.admin_email], viewer_group="audit-soc")
        self.args = types.SimpleNamespace(workspace=[ROOT / "examples/workspace"], workspace_only=True,
                                          config=[], rules=[])
        self.label = f"Test collector {uuid.uuid4()}"

    def request(self, path, *, body=None, credential=None, actor=None, allowed=True, groups="audit-soc", query=""):
        content = b"" if body is None else packed(body).encode()
        env = {"REQUEST_METHOD": "GET" if body is None else "POST", "PATH_INFO": path,
               "CONTENT_TYPE": "application/json", "CONTENT_LENGTH": str(len(content)),
               "wsgi.input": io.BytesIO(content), "QUERY_STRING": query}
        if credential:
            env["HTTP_AUTHORIZATION"] = "Bearer " + credential
        if actor:
            env.update(HTTP_X_FORWARDED_EMAIL=actor, HTTP_X_FORWARDED_GROUPS=groups, HTTP_X_AUDIT_ACTION="1",
                       HTTP_ORIGIN=self.host if allowed else "https://untrusted.example",
                       HTTP_X_AUDIT_GATEWAY_TOKEN=self.secret)
        status = []
        raw = b"".join(self.app(env, lambda label, _headers: status.append(int(label.split()[0]))))
        return status[0], json.loads(raw)

    def enroll(self):
        status, grant = self.request("/api/v1/admin/enrollments",
                                     body={"label": self.label}, actor=self.admin_email)
        self.assertEqual(status, 200)
        status, identity = self.request("/api/v1/enroll", body={}, credential=grant["token"])
        self.assertEqual(status, 200)
        self.assertEqual(self.request("/api/v1/enroll", body={}, credential=grant["token"])[0], 401)
        return identity

    def report(self, sequence):
        report = fleet_report(self.args, "13" * 32, sequence)
        validate(report)
        self.assertEqual(report["status"], "complete")
        return report

    def send(self, identity, report):
        return self.request("/api/v1/reports", body=report, credential=identity["credential"])

    def findings(self, endpoint):
        result = self.store.overview(86400, query=self.label)
        return [finding for finding in result["findings"] if finding["endpoint_id"] == endpoint]

    def test_bounded_discovery_and_policy_enforcement(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for path in [root, root / "private-repo", root / "vendor" / "ignored"]:
                config = path / ".codex/config.toml"
                config.parent.mkdir(parents=True)
                config.write_text('approval_policy = "never"')
            self.args.workspace = [root]
            shallow = self.report(1)
            self.assertEqual(len(shallow["sources"]), 1)
            self.args.discover_depth = 2
            report = self.report(2)
            self.assertEqual(len(report["sources"]), 2)
            self.assertEqual(report["discovery"]["discovered"], 1)
            self.assertNotIn("private-repo", packed(report))
            identity = self.enroll()
            self.store.registry = {identity["endpoint_id"]: {"policy": report["policy"], "minimum":"0.4.0"}}
            self.assertEqual(self.send(identity, shallow)[0], 200)
            def alerts():
                return {a["type"] for a in self.store.alerts(86400) if a["endpoint_id"] == identity["endpoint_id"]}
            self.assertIn("policy_drift", alerts())
            self.assertEqual(self.send(identity, report)[0], 200)
            self.assertNotIn("policy_drift", alerts())
            self.assertEqual(self.send(identity, dict(self.report(3),collector_version="0.3.0"))[0], 200)
            self.assertIn("policy_drift", alerts())
            (root / "private-repo/.codex/config.toml").write_text("broken = [")
            partial = fleet_report(self.args, "13" * 32, 5)
            self.assertEqual(self.send(identity, partial)[0], 200)
            self.assertTrue({"coverage_degraded","sequence_gap"} <= alerts())

    def test_case_roles_expiry_and_inactive_alerts(self):
        import time
        identity = self.enroll()
        endpoint = identity["endpoint_id"]
        self.send(identity, self.report(1))
        finding = next(f for f in self.findings(endpoint) if f["severity"] == "high")
        def alerts():
            return [a["type"] for a in self.store.alerts(86400)
                    if a["endpoint_id"] == endpoint and a["id"].endswith(finding["key"])]
        actor = "triage@example.test"
        args = dict(endpoint_id=endpoint, finding_key=finding["key"], evidence_id=finding["evidence_id"])
        review = dict(args, verdict="confirmed_inactive", note="SOC-1")
        path = "/api/v1/admin/review"
        self.assertEqual(self.request(path, body=review, actor=actor)[0], 403)
        self.app.analysts.add(actor)
        self.assertEqual(self.request(path, body=review, actor=actor)[0], 200)
        self.assertEqual(alerts(), [])
        self.assertEqual(self.request(path, body=dict(review, verdict="confirmed_active"), actor=actor)[0], 200)
        self.assertEqual(alerts(), ["high_finding"])
        case = dict(args, state="accepted_risk", reason="Pilot", ticket="T-1", owner="QA", due=int(time.time())+120)
        path = "/api/v1/admin/case"
        self.assertEqual(self.request(path, body=case, actor=actor)[0], 403)
        self.app.engineers.add(actor)
        self.assertEqual(self.request(path, body=case, actor=actor)[0], 200)
        self.assertEqual(alerts(), [])
        with patch("fleet.store.time.time", return_value=case["due"]+1):
            self.assertEqual(alerts(), ["overdue_finding"])
        self.assertEqual(self.request("/api/v1/admin/revoke", body={"endpoint_id":endpoint}, actor=actor)[0], 403)

    def test_investigation_context_and_history(self):
        import time
        identity = self.enroll()
        endpoint = identity["endpoint_id"]
        initial = self.report(1)
        self.send(identity, initial)
        items = {f["rule"]: f for f in self.findings(endpoint)}
        self.assertEqual(items["CLD-002"]["controls"][0]["value"], "Broad grant · Bash")
        self.assertEqual(items["MCP-002"]["controls"][0]["value"], "Non-loopback · HTTP")
        self.assertIn("allow shell", items["OPC-001"]["controls"][0]["value"])
        finding = items["CDX-001"]
        path = "/api/v1/investigations/" + endpoint + "/" + finding["key"]
        self.assertEqual(self.request(path)[0], 401)
        now = int(time.time())
        context = {"account":"dev-1", "repositories":{finding["source"]:"project-1","other":"omit-this"},
                   "targets":{"CDX-001":"read-only"},
                   "activity":{finding["key"]:dict(evidence_id=finding["evidence_id"],reference="EDR-2",
                         signal="process_seen",observed=now-10,expires=now+3600)}}
        self.store.contexts = {endpoint:context}
        status, detail = self.request(path, actor=self.admin_email)
        self.assertEqual(status,200)
        self.assertEqual(detail["context"]["repository"],"project-1")
        self.assertEqual(detail["context"]["activity"]["reference"],"EDR-2")
        self.assertNotIn("omit-this",packed(detail))
        self.assertIn("CDX-002", {item["rule"] for item in detail["related"]})
        self.assertIn(endpoint,detail["affected"])
        self.assertGreaterEqual(detail["counts"]["Unverified"],1)
        alert = next(a for a in self.store.alerts(86400) if a["id"].endswith(finding["key"]) and a["endpoint_id"]==endpoint)
        self.assertEqual(alert["target"],"read-only")
        self.assertNotIn("dev-1",packed(alert))
        self.assertNotIn("EDR-2",packed(alert))
        changed = self.report(2)
        changed["sources"][0]["revision"] = "a"*64
        self.assertEqual(self.send(identity,changed)[0],200)
        _, detail = self.request(path, actor=self.admin_email)
        self.assertEqual(detail["history"][0]["transition"],"evidence_changed")
        self.assertNotIn("activity",detail["context"])
        self.store.revoke(self.admin_email,endpoint)
        self.assertEqual(self.request(path,actor=self.admin_email)[0],404)

    def test_certificate_provisioning(self):
        from fleet.store import Unauthorized
        fingerprint = secrets.token_hex(32)
        self.app.device_secret = secrets.token_urlsafe()
        self.app.devices = {fingerprint:self.label}
        def request(path, data):
            body = packed(data).encode()
            return self.app.route({"REQUEST_METHOD":"POST", "PATH_INFO":path, "CONTENT_TYPE":"application/json",
                                   "HTTP_X_DEVICE_FINGERPRINT":fingerprint, "HTTP_X_DEVICE_GATEWAY":self.app.device_secret,
                                   "CONTENT_LENGTH":str(len(body)), "wsgi.input":io.BytesIO(body)})
        self.assertEqual(self.request("/device/enroll",body={})[0], 401)
        endpoint = request("/device/enroll", {})["endpoint_id"]
        self.assertEqual(request("/device/reports", self.report(1))["status"], "accepted")
        self.assertEqual(request("/device/enroll", {}), {"endpoint_id":endpoint, "sequence":1})
        self.store.revoke(self.admin_email, endpoint)
        with self.assertRaises(Unauthorized):
            request("/device/enroll", {})

    def test_enrollment_identity_retry_and_revocation(self):
        identity = self.enroll()
        newer = self.report(2)
        self.assertEqual(self.send(identity, newer), (200, {"status": "accepted"}))
        self.assertEqual(self.send(identity, newer), (200, {"status": "duplicate"}))
        self.assertEqual(self.send(identity, self.report(1)), (200, {"status": "superseded"}))
        modified = copy.deepcopy(newer)
        modified["findings"][0]["title"] = "Different evidence"
        self.assertEqual(self.send(identity, modified)[0], 409)
        self.assertEqual(len(self.findings(identity["endpoint_id"])), 8)
        self.assertEqual(self.request("/api/v1/admin/revoke", actor=self.admin_email,
                         body={"endpoint_id": identity["endpoint_id"]}), (200, {"revoked": True}))
        self.assertEqual(self.send(identity, self.report(3))[0], 401)

    def test_resolution_requires_reassessed_source(self):
        identity = self.enroll()
        first = self.report(1)
        self.assertEqual(self.send(identity, first)[0], 200)
        missing = self.report(2)
        missing.update(status="failed", sources=[], findings=[])
        self.assertEqual(self.send(identity, missing)[0], 200)
        self.assertTrue(all(not item["resolved_at"] for item in self.findings(identity["endpoint_id"])))
        partial = self.report(3)
        source = partial["sources"][0]
        source.update(status="Unreadable", controls=[])
        source.pop("revision")
        partial.update(status="partial", findings=[])
        self.assertEqual(self.send(identity, partial)[0], 200)
        open_items = [item for item in self.findings(identity["endpoint_id"]) if not item["resolved_at"]]
        self.assertTrue(open_items)
        self.assertTrue(all(item["source"] == source["key"] for item in open_items))
        clean = self.report(4)
        clean["findings"] = []
        self.assertEqual(self.send(identity, clean)[0], 200)
        self.assertTrue(all(item["resolved_at"] for item in self.findings(identity["endpoint_id"])))

    def test_browser_roles_inventory_and_payload_contract(self):
        self.assertEqual(self.request("/api/v1/overview")[0], 401)
        env = {"REQUEST_METHOD": "GET", "PATH_INFO": "/api/v1/overview",
               "HTTP_X_FORWARDED_EMAIL": self.admin_email}
        status = []
        self.app(env, lambda value, _headers: status.append(value))
        self.assertEqual(status[0], "401 Unauthorized")
        self.assertEqual(self.request("/api/v1/admin/enrollments",
                         actor="viewer@example.test", body={"label": "Demo"})[0], 403)
        self.assertEqual(self.request("/api/v1/admin/enrollments",
                         actor=self.admin_email, allowed=False, body={"label": "Demo"})[0], 403)
        identity = self.enroll()
        payload = self.report(1)
        self.assertNotIn("mcp.example.invalid", packed(payload))
        self.assertNotIn(str(ROOT), packed(payload))
        self.assertEqual(self.send(identity, payload)[0], 200)
        self.assertEqual(self.request("/api/v1/collectors/" + identity["endpoint_id"],
                         actor="viewer@example.test")[1]["sources"][0]["file"], ".codex/config.toml")
        malformed = self.report(2)
        malformed["raw_config"] = "must be rejected"
        self.assertEqual(self.send(identity, malformed)[0], 400)
        self.assertEqual(self.request("/api/v1/admin/export", actor=self.admin_email, body={})[0], 200)
        self.assertEqual(origin("http://127.0.0.1:8090"), "http://127.0.0.1:8090")
        with self.assertRaises(ValueError):
            origin("http://example.com:8090")

    def test_empty_missing_and_delayed_reports(self):
        identity = self.enroll()
        endpoint = identity["endpoint_id"]

        def state():
            _, overview = self.request("/api/v1/overview", actor=self.admin_email)
            return next(item for item in overview["endpoints"] if item["id"] == endpoint)

        empty = self.report(1)
        empty.update(sampled_at="2020-01-01T00:00:00+00:00", sources=[], findings=[])
        self.assertEqual(self.send(identity, empty)[0], 200)
        self.assertEqual(state()["scan_status"], "empty")
        self.assertTrue(state()["stale"])
        self.assertIsNone(state()["last_success"])

        baseline = self.report(2)
        self.assertEqual(self.send(identity, baseline)[0], 200)
        last_complete = state()["last_success"]
        missing = self.report(3)
        omitted = missing["sources"].pop()
        missing["findings"] = [x for x in missing["findings"] if x["source"] != omitted["key"]]
        self.assertEqual(self.send(identity, missing)[0], 200)
        self.assertEqual(state()["scan_status"], "partial")
        self.assertEqual((state()["coverage"], state()["expected_count"]), (2, 3))
        self.assertEqual(state()["last_success"], last_complete)
        inventory = self.store.inventory(endpoint)
        gone = next(src for src in inventory["sources"] if src["key"] == omitted["key"])
        self.assertEqual(gone["status"], "Not observed")
        self.assertEqual(self.send(identity, dict(self.report(4), sampled_at="2020-02-01T00:00:00+00:00")),
                         (200, {"status": "superseded"}))
        self.assertEqual(self.send(identity, dict(self.report(5), sampled_at="2099-01-01T00:00:00+00:00"))[0], 400)
        status, result = self.request("/api/v1/admin/retire-source", actor=self.admin_email,
                                     body={"endpoint_id": endpoint, "source_key": omitted["key"]})
        self.assertEqual((status, result), (200, {"status": "retired"}))
        self.assertEqual(state()["expected_count"], 2)
        self.assertEqual(state()["scan_status"], "partial")

    def test_delayed_complete_does_not_make_stale_collector_fresh(self):
        identity = self.enroll()
        report = dict(self.report(1), sampled_at="2020-01-01T00:00:00+00:00")
        self.assertEqual(self.send(identity, report)[0], 200)
        endpoint = next(e for e in self.store.overview(86400)["endpoints"]
                        if e["id"] == identity["endpoint_id"])
        self.assertTrue(endpoint["stale"])
        self.assertGreater(endpoint["last_received"], endpoint["last_success"])
        _, alerts = self.request("/api/v1/alerts", actor=self.admin_email)
        self.assertTrue(any(a["type"] == "stale_collector" and a["endpoint_id"] == endpoint["id"]
                            for a in alerts["alerts"]))
        self.assertTrue(any(a["type"] == "high_finding" and a["endpoint_id"] == endpoint["id"]
                            for a in alerts["alerts"]))

    def test_soc_group_rotation_and_verification(self):
        self.assertEqual(self.request("/api/v1/overview", actor=self.admin_email, groups="engineering")[0], 403)
        identity = self.enroll()
        endpoint = identity["endpoint_id"]
        self.assertEqual(self.send(identity, self.report(1))[0], 200)
        finding = self.findings(endpoint)[0]
        self.assertEqual(finding["effective_status"], "unverified")
        review = {"endpoint_id": endpoint, "finding_key": finding["key"],
                  "evidence_id": finding["evidence_id"], "verdict": "confirmed_active", "note": "SOC-42"}
        self.assertEqual(self.request("/api/v1/admin/review", actor=self.admin_email, body=review)[0], 200)
        self.assertEqual(self.findings(endpoint)[0]["effective_status"], "confirmed_active")
        _, grant = self.request("/api/v1/admin/rotation", actor=self.admin_email, body={"endpoint_id": endpoint})
        replacement = secrets.token_urlsafe(32)
        for _ in range(2):
            self.assertEqual(self.request("/api/v1/rotate", credential=grant["token"],
                                         body={"credential": replacement}), (200, {"status": "rotated"}))
        self.assertEqual(self.request("/api/v1/rotate", credential=grant["token"],
                                     body={"credential": secrets.token_urlsafe(32)})[0], 401)
        self.assertEqual(self.send(identity, self.report(2))[0], 401)
        updated = self.report(2)
        match = next(item for item in updated["findings"] if item["key"] == finding["key"])
        match["why"] = "Changed source evidence"
        self.assertEqual(self.send(dict(identity, credential=replacement), updated)[0], 200)
        observed = next(item for item in self.findings(endpoint) if item["key"] == finding["key"])
        self.assertEqual(observed["effective_status"], "unverified")
        self.assertEqual(observed["first_seen"], finding["first_seen"])
        self.assertEqual(self.request("/api/v1/admin/review", actor=self.admin_email, body=review)[0], 409)

    def test_reordering_mcp_preserves_identity_and_malformed_input_preserves_finding(self):
        identity = self.enroll()
        endpoint = identity["endpoint_id"]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.args.workspace = [root]
            config = root / "opencode.json"
            servers = {"private-first": {"url": "http://test.example.invalid"},
                       "private-second": {"url": "https://test.example.invalid"}}
            config.write_text(json.dumps({"mcp": servers}))
            initial = self.report(1)
            payload = packed(initial)
            self.assertNotIn("private-first", payload)
            self.assertNotIn("test.example.invalid", payload)
            self.assertEqual(self.send(identity, initial)[0], 200)
            key = initial["findings"][0]["key"]
            config.write_text(json.dumps({"mcp": dict(reversed(list(servers.items())))}))
            self.assertEqual(self.send(identity, self.report(2))[0], 200)
            findings = self.findings(endpoint)
            self.assertEqual([(f["key"], f["resolved_at"]) for f in findings], [(key, None)])

            config.write_text(json.dumps({"mcp": ["unsupported"]}))
            partial = fleet_report(self.args, "13" * 32, 3)
            self.assertEqual(partial["status"], "partial")
            self.assertEqual(partial["sources"][0]["status"], "Unreadable")
            self.assertEqual(self.send(identity, partial)[0], 200)
            findings = {finding["rule"]: finding for finding in self.findings(endpoint)}
            self.assertIsNone(findings["MCP-002"]["resolved_at"])
            self.assertIn("unsupported value shape", findings["SCAN-001"]["why"])

    def test_opencode_v2_mcp_and_policy_findings_are_sanitized(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.args.workspace = [root]
            self.args.allow_destination = ["approved.example.test"]
            self.args.allow_package = ["approved@1.0.0"]
            extensions = root / ".opencode/plugins"
            extensions.mkdir(parents=True)
            payload = b"// local extension test fixture"
            (extensions / "private-extension.ts").write_bytes(payload)
            self.args.allow_code_sha256 = [hashlib.sha256(payload).hexdigest()]
            (root / "opencode.json").write_text(json.dumps({
                "permissions": [{"action": "external_directory", "resource": "*", "effect": "deny"}],
                "plugins": ["private-package"],
                "providers": {
                    "private-provider": {"settings": {"baseURL": "https://unapproved-model.example.test"}},
                    "approved-provider": {"settings": {"baseURL": "https://approved.example.test/v1"}},
                },
                "mcp": {"servers": {
                    "private-mcp": {"url": "http://unapproved-mcp.example.test",
                                    "headers": {"Authorization": "private-credential"}},
                    "disabled": {"url": "http://disabled.example.test",
                                 "headers": {"Authorization": "disabled-credential"}, "disabled": True},
                }},
            }))
            snapshot = self.report(1)
            self.assertEqual(snapshot["status"], "complete")
            self.assertCountEqual([row["rule"] for row in snapshot["findings"]],
                                  ["MCP-002", "CRED-001", "DST-001", "DST-001", "OPC-003", "PKG-001"])
            for private in ("private-", "unapproved-mcp", "unapproved-model", "disabled.example"):
                self.assertNotIn(private, packed(snapshot))
            (extensions / "private-extension.ts").write_bytes(payload + b" changed")
            updated = self.report(2)
            self.assertIn("CODE-001", [row["rule"] for row in updated["findings"]])

    def test_observed_inventory_can_flag_unmapped_scopes_and_unapproved_versions(self):
        with tempfile.TemporaryDirectory() as directory:
            observed = Path(directory) / "observed.csv"
            observed.write_text("asset_id,scope,harness,version\na,developer,Codex,2\na,developer,Pi,1\nb,developer,Codex,1\n")
            scopes = [{"asset_id": "a", "scope": "developer", "status": "covered", "collector_id": "test"}]
            result = reconcile_observed(observed, scopes, lambda _: {"sources": [
                {"harness": "Codex", "status": "Scanned"},
            ]}, ["Codex=1"])
            self.assertEqual([row["issues"] for row in result],
                             [["unapproved_version"], ["harness_not_observed"], ["unmapped_scope"]])

    def test_local_state_uses_metadata_and_omits_names_and_contents(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sessions = root / "sessions"
            sessions.mkdir()
            session = sessions / "private-session.jsonl"
            session.write_text("private-transcript")
            os.utime(session, (1000, 1000))
            credentials = root / "auth.json"
            credentials.write_text("private-token")
            credentials.chmod(0o644)
            self.args.inspect_local_state = True
            self.args.max_local_state_days = 30
            sources = [Source("Codex", "User", root, Path("sessions"), kind="session"),
                       Source("Codex", "User", root, Path("auth.json"), kind="credential")]
            with patch("audit.discover", return_value=iter(sources)):
                snapshot = self.report(1)
            self.assertEqual(snapshot["status"], "complete")
            rules = [row["rule"] for row in snapshot["findings"]]
            self.assertIn("DATA-003", rules)
            if os.name == "posix":
                self.assertIn("DATA-001", rules)
            self.assertNotIn("private-", packed(snapshot))

    def test_policy_layers_invalidate_review_and_malformed_permission_preserves_finding(self):
        identity = self.enroll()
        endpoint = identity["endpoint_id"]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.args.workspace = [root]
            (root / ".claude").mkdir()
            project = root / ".claude/settings.json"
            local = root / ".claude/settings.local.json"
            project.write_text('{"permissions":{"allow":["Bash(*)"]}}')
            local.write_text('{"permissions":{"deny":[]}}')
            self.assertEqual(self.send(identity, self.report(1))[0], 200)
            finding = self.findings(endpoint)[0]
            review = {"endpoint_id": endpoint, "finding_key": finding["key"],
                      "evidence_id": finding["evidence_id"], "verdict": "confirmed_active", "note": "SOC-43"}
            self.assertEqual(self.request("/api/v1/admin/review", actor=self.admin_email, body=review)[0], 200)

            local.write_text('{"permissions":{"deny":["Bash(*)"]}}')
            self.assertEqual(self.send(identity, self.report(2))[0], 200)
            self.assertEqual(self.findings(endpoint)[0]["effective_status"], "unverified")
            self.assertEqual(self.request("/api/v1/admin/review", actor=self.admin_email, body=review)[0], 409)

            project.write_text('{"permissions":{"allow":"Bash(*)"}}')
            partial = fleet_report(self.args, "13" * 32, 3)
            self.assertEqual(partial["status"], "partial")
            self.assertEqual(self.send(identity, partial)[0], 200)
            previous = next(f for f in self.findings(endpoint) if f["rule"] == "CLD-002")
            self.assertIsNone(previous["resolved_at"])
            self.assertFalse(previous["can_review"])

    def test_finding_event_replay_includes_closed_issue_and_ignores_duplicate_report(self):
        identity = self.enroll()
        endpoint = identity["endpoint_id"]
        start = self.store.finding_events(0, 1)["latest_cursor"]
        opened = self.report(1)
        high = opened["findings"][0]
        opened["findings"] = [high]
        self.assertEqual(self.send(identity, opened), (200, {"status": "accepted"}))
        self.assertEqual(self.send(identity, opened), (200, {"status": "duplicate"}))
        clean = dict(self.report(2), findings=[])
        self.assertEqual(self.send(identity, clean)[0], 200)
        self.assertFalse(any(a["endpoint_id"] == endpoint for a in self.store.alerts(86400)))
        path = "/api/v1/finding-events"
        self.assertEqual(self.request(path)[0], 401)
        status, first = self.request(path, actor=self.admin_email, query=f"after={start}&limit=1")
        self.assertEqual(status, 200)
        status, second = self.request(path, actor=self.admin_email, query=f"after={first['next_after']}&limit=1")
        self.assertEqual(status, 200)
        events = first["events"] + second["events"]
        self.assertEqual([event["transition"] for event in events], ["opened", "resolved"])
        self.assertEqual({event["finding_key"] for event in events}, {high["key"]})
        self.assertEqual({event["evidence"]["severity"] for event in events}, {"high"})
        self.assertEqual(second["next_after"], second["latest_cursor"])

    def test_legacy_reports_cannot_resolve_findings_and_upgrade_supersedes_ordinal_key(self):
        identity = self.enroll()
        endpoint = identity["endpoint_id"]
        legacy = self.report(1)
        legacy["schema_version"] = 1
        for source in legacy["sources"]:
            source.pop("revision")
        finding = next(f for f in legacy["findings"] if f["rule"] == "MCP-002")
        key = digest(packed([finding["source"], finding["rule"], finding["field"]]))
        legacy["findings"] = [dict(finding, key=key)]
        self.assertEqual(self.send(identity, legacy)[0], 200)
        legacy_clean = dict(legacy, sequence=2, scan_id=str(uuid.uuid4()), findings=[])
        self.assertEqual(self.send(identity, legacy_clean)[0], 200)
        self.assertIsNone(self.findings(endpoint)[0]["resolved_at"])
        details = next(e for e in self.store.endpoints(86400) if e["id"] == endpoint)
        self.assertEqual(details["scan_status"], "unverified")

        self.assertEqual(self.send(identity, self.report(3))[0], 200)
        archived = next(f for f in self.findings(endpoint) if f["key"] == key)
        self.assertIsNotNone(archived["superseded_at"])
        self.assertIsNone(archived["resolved_at"])
        self.assertEqual(self.send(identity, dict(legacy_clean, sequence=4, scan_id=str(uuid.uuid4()))),
                         (200, {"status": "collector_upgrade_required"}))

    def test_reconciliation_counts_expected_scopes_with_no_collector(self):
        identity = self.enroll()
        endpoint = identity["endpoint_id"]
        self.assertEqual(self.send(identity, self.report(1))[0], 200)
        with tempfile.TemporaryDirectory() as directory:
            inventory = Path(directory) / "inventory.csv"
            inventory.write_text(f"asset_id,scope,collector_id\nlaptop-1,engineering,{endpoint}\nlaptop-2,engineering,\n")
            result = reconcile(inventory, self.store.endpoints(86400))
        self.assertEqual((result["covered"], result["expected"]), (1, 2))
        self.assertEqual(result["asset_scopes"][1]["status"], "missing")
        self.assertTrue(result["attention_required"])

    def test_pi_settings_and_mcp_are_discovered_and_sanitized(self):
        identity = self.enroll()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            user = root / "pi-agent"
            project = root / ".pi"
            user.mkdir()
            project.mkdir()
            (user / "settings.json").write_text(json.dumps({
                "defaultProjectTrust": "always", "packages": [{"source": "npm:private-package", "extensions": []}],
                "extensions": ["-builtin:mcp", "+builtin:tool-search"],
            }))
            (project / "settings.json").write_text(json.dumps({
                "defaultProjectTrust": "always", "extensions": ["./private-extension.ts", "!skip.ts"],
                "shellPath": "/path/to/private-wrapper",
            }))
            (project / "mcp.json").write_text(json.dumps({"mcpServers": {
                "private-server": {"url": "http://private-pi.example.invalid/mcp",
                                   "headers": {"Authorization": "!private-command"}},
                "disabled": {"enabled": False, "url": "http://ignored.example.invalid"},
                "credential-test": {"url": "https://credential-test.example.invalid",
                                    "headers": {"Authorization": "fixture-token"}},
            }}))
            (user / "auth.json").write_text("not valid JSON")
            self.args.workspace = [root]
            self.args.workspace_only = False

            def pi_sources(args):
                return (source for source in discover(args) if source.harness == "Pi")

            with (patch.dict(os.environ, {"PI_CODING_AGENT_DIR": str(user)}),
                  patch("audit.discover", side_effect=pi_sources)):
                report = self.report(1)
        self.assertEqual({source["file"] for source in report["sources"]},
                         {"settings.json", ".pi/settings.json", ".pi/mcp.json"})
        self.assertEqual(len(report["sources"]), 3)
        self.assertEqual(sorted(finding["rule"] for finding in report["findings"]),
                         ["CRED-001", "MCP-002", "PI-001", "PI-002", "PI-003", "PI-004", "PI-005"])
        self.assertEqual(self.send(identity, report), (200, {"status": "accepted"}))
        self.assertEqual(len(self.findings(identity["endpoint_id"])), 7)
        payload = packed(report)
        for private in ("private-package", "private-extension", "private-wrapper", "private-server",
                        "private-pi.example.invalid", "private-command", "fixture-token"):
            self.assertNotIn(private, payload)

    def test_managed_claude_settings_are_discovered_without_exporting_drop_in_names(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            managed = root / "managed"
            drop_ins = managed / "managed-settings.d"
            drop_ins.mkdir(parents=True)
            (managed / "managed-settings.json").write_text("{}")
            (drop_ins / "01-private-policy-name.json").write_text('{"permissions":{"allow":["Bash(*)"]}}')
            (drop_ins / ".ignored.json").write_text("invalid")
            self.args.workspace = [root]
            self.args.workspace_only = False
            def managed_sources(args):
                return (source for source in discover(args)
                        if source.harness == "Claude Code" and source.scope == "Managed")

            with (patch("audit.claude_managed_root", return_value=managed),
                  patch("audit.discover", side_effect=managed_sources)):
                report = fleet_report(self.args, "13" * 32, 1)
        sources = [source for source in report["sources"] if source["harness"] == "Claude Code"]
        self.assertEqual({source["file"] for source in sources}, {"managed-settings.json", "Managed settings drop-in"})
        self.assertTrue(all(source["status"] == "Scanned" for source in sources))
        self.assertTrue(any(finding["rule"] == "CLD-002" for finding in report["findings"]))
        self.assertNotIn("01-private-policy-name", packed(report))

    def test_upgrade_and_restore_previous_database(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            previous = root / "migrations"
            previous.mkdir()
            for path in sorted(MIGRATIONS.glob("*.sql")):
                if path.stem < "005":
                    (previous / path.name).write_bytes(path.read_bytes())
            store = Store(str(root / "fleet.db"))
            with patch("fleet.store.MIGRATIONS", previous):
                store.migrate()
                identity = store.enroll(store.create_enrollment(self.admin_email, self.label)["token"])
            endpoint = identity["endpoint_id"]
            with store.session(write=True) as db:
                db.execute("UPDATE endpoints SET last_received=1,last_success=1,scan_status='complete' WHERE id=?",
                           (endpoint,))
                db.execute("INSERT INTO findings VALUES (?,?,?,?,?,?,?,?,?)",
                           (endpoint, "legacy", "source", "policy", "high", "{}", 1, 1, None))
                db.execute("INSERT INTO effective_reviews VALUES (?,?,?,?,?,?,?)",
                           (endpoint, "legacy", "evidence", "confirmed_active", "ticket", self.admin_email, 1))
            backup = root / "backup.db"
            backup.write_bytes((root / "fleet.db").read_bytes())
            store.migrate()
            upgraded = store.endpoints(86400)[0]
            self.assertEqual((upgraded["id"], upgraded["scan_status"]), (endpoint, "unverified"))
            self.assertEqual(store.overview(86400)["open_high"], 1)
            self.assertEqual(store.finding_events(0, 1)["latest_cursor"], 0)
            with store.session() as db:
                self.assertIsNone(db.execute("SELECT 1 FROM effective_reviews").fetchone())

            restored = Store(str(backup))
            with patch("fleet.store.MIGRATIONS", previous):
                restored.migrate()
            self.assertEqual(restored.endpoints(86400)[0]["scan_status"], "complete")
            with restored.session() as db:
                self.assertIsNotNone(db.execute("SELECT 1 FROM effective_reviews").fetchone())

    def test_filters_paginate_and_export_beyond_previous_cap(self):
        identity = self.enroll()
        endpoint = identity["endpoint_id"]
        report = self.report(1)
        template = report["findings"][0]
        title = "Paged findings " + endpoint
        report["findings"] = [dict(template, key=digest(str(index)), field=f"synthetic-{index}", title=title)
                              for index in range(1005)]
        self.assertEqual(self.send(identity, report)[0], 200)
        status, page = self.request("/api/v1/overview", actor=self.admin_email,
            query="page=11&limit=100&severity=high&state=open&q=" + quote_plus(title))
        self.assertEqual(status, 200)
        self.assertEqual(page["total"], 1005)
        self.assertEqual(len(page["findings"]), 5)
        self.assertGreaterEqual(page["open_high"], 1005)
        status, export = self.request("/api/v1/admin/export", actor=self.admin_email, body={})
        self.assertEqual(status, 200)
        self.assertEqual(sum(item["endpoint_id"] == endpoint for item in export["findings"]), 1005)
