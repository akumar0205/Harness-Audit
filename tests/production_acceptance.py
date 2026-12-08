"""Run inside the disposable acceptance network, using the real TLS gateway."""
import argparse
import http.cookiejar
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
from urllib.error import HTTPError
from urllib.request import Request, HTTPSHandler, HTTPCookieProcessor, build_opener


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("certificate")
    parser.add_argument("collector")
    args = parser.parse_args()
    tls = ssl.create_default_context(cafile=args.certificate)
    origin = "https://audit.test"

    def session(account):
        opener = build_opener(HTTPSHandler(context=tls), HTTPCookieProcessor(http.cookiejar.CookieJar()))
        opener.addheaders = [("X-Fixture-Account", account)]
        return opener

    def call(opener, path, *, body=None, headers=None):
        data = None if body is None else json.dumps(body).encode()
        request = Request(origin + path, data, headers or {})
        if data is not None:
            for name, value in {"Content-Type": "application/json", "Origin": origin, "X-Audit-Action": "1"}.items():
                request.add_header(name, value)
        try:
            with opener.open(request, timeout=8) as response:
                return response.status, response.read()
        except HTTPError as error:
            return error.code, error.read()

    anonymous = session("")
    assert call(anonymous, "/api/v1/reports", body={})[0] == 401
    assert call(anonymous, "/api/v1/rotate", body={})[0] == 401
    forged = {"X-Forwarded-Email": "admin@example.test", "X-Forwarded-Groups": "harness-soc",
              "X-Audit-Gateway-Token": "fixture-gateway-secret-not-production"}
    assert call(anonymous, "/api/v1/overview", headers=forged)[0] >= 400
    outsider = session("outsider")
    assert call(outsider, "/")[0] in (401, 403)
    viewer = session("viewer")
    status, response = call(viewer, "/")
    assert status == 200, (status, response[:350])
    assert json.loads(call(viewer, "/api/v1/overview")[1])["admin"] is False
    assert call(viewer, "/api/v1/admin/enrollments", body={"label": "deny"}, headers=forged)[0] == 403
    admin = session("admin")
    assert call(admin, "/")[0] == 200
    assert json.loads(call(admin, "/api/v1/overview")[1])["admin"] is True
    status, payload = call(admin, "/api/v1/admin/enrollments", body={"label": "Packaged collector"})
    assert status == 200
    with tempfile.TemporaryDirectory() as directory:
        command = [sys.executable, args.collector, "--state", str(Path(directory) / "state")]
        env = dict(os.environ, SSL_CERT_FILE=args.certificate)
        subprocess.run(command + ["enroll", "--server", origin], input=json.loads(payload)["token"] + "\n",
                       text=True, check=True, env=env)
        run = command + ["run", "--workspace-only", "--workspace", "/app/examples/workspace"]
        subprocess.run(run, check=True, env=env)
        overview = json.loads(call(admin, "/api/v1/overview")[1])
        endpoint = next(item for item in overview["endpoints"] if item["label"] == "Packaged collector")
        assert endpoint["expected_count"] == 3 and endpoint["scan_status"] == "complete"
        expected_rules = ["CDX-001", "CDX-002", "CLD-002", "CLD-003", "MCP-001", "MCP-002",
                          "OPC-001", "OPC-004"]
        observed_rules = sorted(item["rule"] for item in overview["findings"])
        assert observed_rules == expected_rules, observed_rules
        status, payload = call(admin, "/api/v1/admin/rotation", body={"endpoint_id": endpoint["id"]})
        assert status == 200
        subprocess.run(command + ["rotate"], input=json.loads(payload)["token"] + "\n",
                       text=True, check=True, env=env)
        subprocess.run(run, check=True, env=env)
        refreshed = json.loads(call(admin, "/api/v1/overview")[1])
        assert [item["id"] for item in refreshed["endpoints"]] == [endpoint["id"]]
        before = sorted((item["key"], item["rule"]) for item in overview["findings"])
        after = sorted((item["key"], item["rule"]) for item in refreshed["findings"])
        assert after == before, (before, after)
    print("Verified TLS, signed OIDC login, SOC group and role enforcement, and packaged collector rotation.")


if __name__ == "__main__":
    main()
