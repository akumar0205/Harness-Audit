"""Fleet dashboard and authenticated collector API."""
import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
from collections.abc import Iterable
import hmac
import json
import logging
import os
from pathlib import Path
import time
from urllib.parse import parse_qs, urlsplit
from wsgiref.simple_server import make_server

from audit import reject_constant, unique_keys
from .protocol import MAX_BODY, TOKEN, SEVERITY, fields, hex_key, integer, packed, string, validate
from .operations import valid_case, validate_registry
from .store import Conflict, Store, Unauthorized

BASE = Path(__file__).resolve().parent
LOG = logging.getLogger("harness-audit")


@dataclass
class Export:
    chunks: Iterable[bytes]


def filters(query_string):
    values = parse_qs(query_string, keep_blank_values=True, max_num_fields=5)
    if set(values) - {"q", "severity", "state", "page", "limit"} or any(len(v) != 1 for v in values.values()):
        raise ValueError("Invalid findings filters")
    arguments = {key: value[0] for key, value in values.items()}
    query = arguments.get("q", "").strip()
    severity = arguments.get("severity", "")
    state = arguments.get("state", "")
    page = int(arguments.get("page", 1))
    size = int(arguments.get("limit", 50))
    if (len(query) > 200 or severity not in ("", *SEVERITY) or state not in ("", "open", "resolved", "superseded")
            or not 1 <= page <= 1_000_000 or not 1 <= size <= 100):
        raise ValueError("Invalid findings filters")
    return dict(query=query, severity=severity, state=state, page=page, size=size)


def event_page(query_string):
    values = parse_qs(query_string, keep_blank_values=True, max_num_fields=2)
    if set(values) - {"after", "limit"} or any(len(v) != 1 for v in values.values()):
        raise ValueError("Invalid finding event filters")
    after = int(values.get("after", ["0"])[0])
    limit = int(values.get("limit", ["100"])[0])
    if not integer(after, 0, 2**63 - 1) or not integer(limit, 1, 500):
        raise ValueError("Invalid finding event cursor or limit")
    return dict(after=after, limit=limit)


class Problem(ValueError):
    def __init__(self, status, message):
        self.status = status
        super().__init__(message)


def read_body(environ, limit=MAX_BODY):
    if environ.get("CONTENT_TYPE", "").split(";", 1)[0].strip() != "application/json":
        raise Problem("415 Unsupported Media Type", "Expected a JSON request")
    try:
        length = int(environ.get("CONTENT_LENGTH", "0"))
        if length < 1 or length > limit:
            raise Problem("413 Content Too Large", "Invalid request size")
        result = json.loads(environ["wsgi.input"].read(length), object_pairs_hook=unique_keys,
                            parse_constant=reject_constant)
    except (ValueError, RecursionError) as error:
        if isinstance(error, Problem):
            raise
        raise Problem("400 Bad Request", "Invalid JSON request") from None
    return result


def bearer(environ):
    header = environ.get("HTTP_AUTHORIZATION", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not TOKEN.fullmatch(token):
        raise Unauthorized("Expected a collector bearer credential")
    return token


class App:
    def __init__(self, store, *, demo=False, secret="", public_origin="", admins=(), viewer_group="", stale_after=86400):
        if not demo:
            url = urlsplit(public_origin)
            if (len(secret) < 32 or url.scheme != "https" or not url.netloc
                    or url.path or url.query or url.fragment or not admins or not string(viewer_group, 200)
                    or "," in viewer_group):
                raise ValueError("Production requires a gateway secret, HTTPS origin, SOC group, and administrator list")
        self.store = store
        self.demo = demo
        self.secret = secret
        self.origin = public_origin
        self.admins = set(admins)
        self.analysts = set()
        self.engineers = set()
        self.device_secret = ""
        self.devices = {}
        self.viewer_group = viewer_group
        self.stale_after = stale_after

    def browser_user(self, environ):
        if self.demo:
            return "local-demo", True
        actor = environ.get("HTTP_X_FORWARDED_EMAIL", "").strip().lower()
        gateway = environ.get("HTTP_X_AUDIT_GATEWAY_TOKEN", "")
        if not hmac.compare_digest(gateway.encode(), self.secret.encode()) or not string(actor, 254):
            raise Unauthorized("Sign-in is required")
        groups = {group.strip() for group in environ.get("HTTP_X_FORWARDED_GROUPS", "").split(",")}
        if self.viewer_group not in groups:
            raise Problem("403 Forbidden", "SOC group membership required")
        return actor, actor in self.admins

    def route(self, environ):
        method, path = environ["REQUEST_METHOD"], environ["PATH_INFO"]
        if self.demo and environ.get("HTTP_HOST", "").partition(":")[0] not in ("127.0.0.1", "localhost"):
            raise Problem("400 Bad Request", "Demo requires a loopback host")
        if method == "GET" and path == "/healthz":
            with self.store.session() as db:
                db.execute("SELECT version FROM migrations LIMIT 1").fetchone()
            return {"status": "ready"}
        if method == "POST" and path in ("/device/enroll", "/device/reports"):
            presented = environ.get("HTTP_X_DEVICE_GATEWAY", "")
            fingerprint = environ.get("HTTP_X_DEVICE_FINGERPRINT", "").lower()
            if (not self.device_secret or not hmac.compare_digest(self.device_secret.encode(), presented.encode())
                    or not hex_key(fingerprint) or fingerprint not in self.devices):
                raise Unauthorized("Device not approved")
            if path == "/device/enroll":
                if read_body(environ, 64) != {}:
                    raise ValueError("Expected empty enrollment")
                return self.store.provision(fingerprint, self.devices[fingerprint])
            report = read_body(environ)
            validate(report)
            return {"status": self.store.accept("cert:" + fingerprint, report)}
        if method == "POST" and path == "/api/v1/enroll":
            token = bearer(environ)
            if read_body(environ, 64) != {}:
                raise ValueError("Expected an empty JSON object")
            return self.store.enroll(token)
        if method == "POST" and path == "/api/v1/rotate":
            token = bearer(environ)
            payload = read_body(environ, 128)
            if not fields(payload, "credential") or not isinstance(payload["credential"], str) or not TOKEN.fullmatch(payload["credential"]):
                raise ValueError("Invalid replacement credential")
            return self.store.rotate(token, payload["credential"])
        if method == "POST" and path == "/api/v1/reports":
            token = bearer(environ)
            report = read_body(environ)
            validate(report)
            return {"status": self.store.accept(token, report)}
        actor, admin = self.browser_user(environ)
        engineer = admin or actor in self.engineers
        analyst = engineer or actor in self.analysts
        assets = {"/": ("index.html", "text/html"), "/fleet.css": ("fleet.css", "text/css"),
                  "/actions.js": ("actions.js", "text/javascript"), "/actions.css": ("actions.css", "text/css"),
                  "/fleet.js": ("fleet.js", "text/javascript")}
        if method == "GET" and path in assets:
            name, content = assets[path]
            return content, (BASE / "static" / name).read_bytes()
        if method == "GET" and path.startswith("/api/v1/investigations/"):
            parts = path.split("/")
            if len(parts) == 6 and len(parts[4]) == 36 and hex_key(parts[5]):
                detail = self.store.investigation(parts[4], parts[5])
                if detail:
                    return detail
            raise Problem("404 Not Found", "Finding unavailable")
        if method == "GET" and path == "/api/v1/overview":
            options = filters(environ.get("QUERY_STRING", ""))
            return dict(self.store.overview(self.stale_after, **options), admin=admin, analyst=analyst, engineer=engineer, demo=self.demo)
        if method == "GET" and path == "/api/v1/finding-events":
            return self.store.finding_events(**event_page(environ.get("QUERY_STRING", "")))
        if method == "GET" and path == "/api/v1/alerts":
            return {"alerts": self.store.alerts(self.stale_after)}
        if method == "GET" and path.startswith("/api/v1/collectors/"):
            endpoint = path.rsplit("/", 1)[-1]
            inventory = self.store.inventory(endpoint) if len(endpoint) == 36 else None
            if inventory is None:
                raise Problem("404 Not Found", "Collector not found")
            return inventory
        if method == "POST" and path in ("/api/v1/admin/enrollments", "/api/v1/admin/revoke",
                                         "/api/v1/admin/rotation", "/api/v1/admin/review", "/api/v1/admin/case", "/api/v1/admin/retire-source",
                                         "/api/v1/admin/export"):
            if not admin and not (analyst and path.endswith(("/review", "/case"))):
                raise Problem("403 Forbidden", "Administrator access required")
            if (environ.get("HTTP_X_AUDIT_ACTION") != "1"
                    or (not self.demo and environ.get("HTTP_ORIGIN") != self.origin)):
                raise Problem("403 Forbidden", "Invalid request origin")
            data = read_body(environ, 4096)
            if path.endswith("/case"):
                if not valid_case(data):
                    raise ValueError("Supply a case owner, ticket, reason and deadline within one year")
                if data["state"] == "accepted_risk" and not engineer:
                    raise Problem("403 Forbidden", "Security engineer access required")
                return self.store.save_case(actor, data)
            if path.endswith("/export"):
                if data != {}:
                    raise ValueError("Expected an empty JSON object")
                return Export(self.store.export(actor, self.stale_after))
            if path.endswith("/retire-source"):
                if (not fields(data, "endpoint_id source_key") or not string(data["endpoint_id"], 36)
                        or not hex_key(data["source_key"])):
                    raise ValueError("Supply an endpoint and source identifier")
                return self.store.retire_source(actor, data["endpoint_id"], data["source_key"])
            if path.endswith("/review"):
                if (not fields(data, "endpoint_id finding_key evidence_id verdict note")
                        or not string(data["endpoint_id"], 36) or not hex_key(data["finding_key"])
                        or not hex_key(data["evidence_id"]) or data["verdict"] not in ("confirmed_active", "confirmed_inactive")
                        or not string(data["note"], 300)):
                    raise ValueError("Supply a verdict and a short reference to the verification evidence")
                return self.store.review(actor, data["endpoint_id"], data["finding_key"], data["evidence_id"],
                                         data["verdict"], data["note"])
            if path.endswith("/enrollments"):
                if not fields(data, "label") or not string(data["label"], 100):
                    raise ValueError("Provide an endpoint label up to 100 characters")
                return self.store.create_enrollment(actor, data["label"])
            if not fields(data, "endpoint_id") or not string(data["endpoint_id"], 36):
                raise ValueError("Provide an endpoint identifier")
            if path.endswith("/rotation"):
                return self.store.create_rotation(actor, data["endpoint_id"])
            return {"revoked": self.store.revoke(actor, data["endpoint_id"])}
        raise Problem("404 Not Found", "Page not found")

    def __call__(self, environ, start_response):
        status = "200 OK"
        try:
            result = self.route(environ)
        except Problem as error:
            status, result = error.status, {"error": str(error)}
        except Unauthorized as error:
            status, result = "401 Unauthorized", {"error": str(error)}
        except Conflict as error:
            status, result = "409 Conflict", {"error": str(error)}
        except ValueError as error:
            status, result = "400 Bad Request", {"error": str(error)}
        except Exception:
            LOG.error("Request failed")
            status, result = "500 Internal Server Error", {"error": "Request failed"}
        security = [("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"),
                    ("X-Frame-Options", "DENY"), ("Content-Security-Policy",
                     "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")]
        if isinstance(result, Export):
            start_response(status, security + [("Content-Type", "application/json; charset=utf-8"),
                ("Content-Disposition", 'attachment; filename="harness-audit-fleet.json"')])
            return result.chunks
        if isinstance(result, tuple):
            content_type, body = result
        else:
            content_type, body = "application/json", packed(result).encode()
        start_response(status, security + [("Content-Type", f"{content_type}; charset=utf-8"),
                                          ("Content-Length", str(len(body)))])
        return [body]


def seed(store):
    from types import SimpleNamespace
    from collector import fleet_report

    if store.overview(86400)["endpoints"]:
        return
    args = SimpleNamespace(workspace_only=True, workspace=[BASE.parent / "examples/workspace"],
                           config=[], rules=[])
    for label, age in (("Engineering pilot", 0), ("Offline test endpoint", 3 * 86400)):
        grant = store.create_enrollment("demo-seed", label)
        identity = store.enroll(grant["token"])
        report = fleet_report(args, "a1" * 32, 1)
        report["sampled_at"] = datetime.fromtimestamp(time.time() - age, timezone.utc).isoformat()
        store.accept(identity["credential"], report)


def demo_application():
    path = Path(os.environ.get("HARNESS_DEMO_DB", ".fleet-demo/fleet.db"))
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    store = Store(str(path))
    store.migrate()
    seed(store)
    return App(store, demo=True)


def production():
    store = Store(os.environ["HARNESS_DATABASE"])
    if not store.postgres:
        raise ValueError("Production requires PostgreSQL")
    app = App(store, secret=os.environ["HARNESS_GATEWAY_TOKEN"],
              public_origin=os.environ["HARNESS_ORIGIN"],
              admins=[item.strip().lower() for item in os.environ["HARNESS_ADMINS"].split(",") if item.strip()],
              viewer_group=os.environ["HARNESS_VIEWER_GROUP"],
              stale_after=int(os.environ.get("HARNESS_STALE_SECONDS", "86400")))
    app.device_secret = os.getenv("HARNESS_DEVICE_SECRET", "")
    app.devices = json.loads(os.getenv("HARNESS_DEVICES") or "{}")
    if (not isinstance(app.devices, dict) or (app.devices and len(app.device_secret) < 32)
            or any(not hex_key(k) or not string(v, 100) for k, v in app.devices.items())):
        raise ValueError("Invalid managed device configuration")
    store.contexts = json.loads(os.getenv("HARNESS_CONTEXT") or "{}")
    if not isinstance(store.contexts, dict) or any(not isinstance(v, dict) for v in store.contexts.values()):
        raise ValueError("Expected per-collector context objects")
    store.registry = validate_registry(json.loads(os.getenv("HARNESS_BASELINES") or "{}"))
    app.analysts = set(os.getenv("HARNESS_ANALYSTS", "").lower().replace(" ", "").split(",")) - {""}
    app.engineers = set(os.getenv("HARNESS_ENGINEERS", "").lower().replace(" ", "").split(",")) - {""}
    store.migrate()
    return app


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("demo", "prune", "alerts", "finding-events", "reconcile"))
    parser.add_argument("--db", type=Path, default=Path(".fleet-demo/fleet.db"))
    parser.add_argument("--port", type=int, default=8090)
    parser.add_argument("--days", type=int, default=90)
    parser.add_argument("--exit-on-alert", action="store_true", help="Return 1 if the alerts feed is nonempty")
    parser.add_argument("--after", type=int, default=0)
    parser.add_argument("--limit", type=int, default=100)
    parser.add_argument("--inventory", type=Path)
    parser.add_argument("--observed-harnesses", type=Path, help="Compare normalized EDR or software inventory during reconciliation")
    parser.add_argument("--approved-version", action="append", default=[], metavar="HARNESS=VERSION")
    args = parser.parse_args()
    if args.command == "finding-events":
        if not integer(args.after, 0, 2**63 - 1) or not integer(args.limit, 1, 500):
            parser.error("Invalid finding event cursor or limit")
        print(packed(production().store.finding_events(args.after, args.limit)))
        return
    if args.command == "reconcile":
        from .coverage import reconcile, reconcile_observed
        if not args.inventory:
            parser.error("--inventory is required for reconcile")
        if args.approved_version and not args.observed_harnesses:
            parser.error("--approved-version requires --observed-harnesses")
        try:
            app = production()
            result = reconcile(args.inventory, app.store.endpoints(app.stale_after))
            if args.observed_harnesses:
                result["observed_harnesses"] = reconcile_observed(
                    args.observed_harnesses, result["asset_scopes"], app.store.inventory, args.approved_version)
                result["attention_required"] |= any(row["issues"] for row in result["observed_harnesses"])
        except (OSError, ValueError) as error:
            parser.error(str(error))
        print(packed(result))
        return int(result["attention_required"])
    if args.command == "alerts":
        app = production()
        alerts = app.store.alerts(app.stale_after)
        print(packed({"alerts": alerts}))
        return int(bool(alerts) and args.exit_on_alert)
    if args.command == "prune":
        if args.days < 1:
            parser.error("--days must be positive")
        production().store.prune(args.days)
        return
    args.db.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    store = Store(str(args.db))
    store.migrate()
    seed(store)
    with make_server("127.0.0.1", args.port, App(store, demo=True)) as server:
        print(f"Harness Audit demo at http://127.0.0.1:{server.server_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
