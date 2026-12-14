"""Enroll and submit read-only Harness Audit scans from a scheduled endpoint job."""
import argparse
from contextlib import contextmanager
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import secrets
import sqlite3
import ssl
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, Request, build_opener
import uuid

import audit
from fleet.protocol import COLLECTOR_VERSION, MAX_BODY, TOKEN, VERSION, digest, now, packed, validate

DEFAULT_STATE = Path.home() / ".harness-audit"
QUEUE_SIZE = 168


class ServerRejected(ValueError):
    def __init__(self, status):
        self.status = status
        super().__init__(f"Server rejected the request (HTTP {status})")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


def origin(value):
    url = urlsplit(value)
    if (not url.hostname or url.username or url.password or url.path not in ("", "/")
            or url.query or url.fragment):
        raise ValueError("Set an HTTPS server origin without a path, login, or query")
    if url.scheme != "https":
        try:
            local = ipaddress.ip_address(url.hostname).is_loopback
        except ValueError:
            local = False
        if url.scheme != "http" or not local:
            raise ValueError("HTTP is allowed only on numeric loopback addresses")
    return value.rstrip("/")


def vault(reference, value=None, delete=False):
    """Use only native keyring backends, with no file fallback."""
    try:
        if sys.platform == "darwin":
            from keyring.backends.macOS import Keyring
        elif sys.platform == "win32":
            from keyring.backends.Windows import WinVaultKeyring as Keyring
        else:
            from keyring.backends.SecretService import Keyring
        backend = Keyring()
        if delete:
            backend.delete_password("Harness Audit", reference)
            return
        if value:
            backend.set_password("Harness Audit", reference, value)
        result = backend.get_password("Harness Audit", reference)
        if not result or (value and result != value):
            raise ValueError
        return result
    except Exception:
        raise ValueError("Native keyring unavailable. Check keyring installation and user session.") from None


def protect(value, enabled):
    if not enabled:
        return value
    reference = "vault:" + str(uuid.uuid4())
    vault(reference, value)
    return reference


def reveal(value):
    return vault(value) if value.startswith("vault:") else value


def post(server, path, token, data, certificate=None):
    handlers = [NoRedirect()]
    if certificate:
        if not server.startswith("https://"):
            raise ValueError("Device enrollment requires HTTPS")
        context = ssl.create_default_context()
        context.load_cert_chain(certificate, password=lambda: b"")
        handlers.append(HTTPSHandler(context=context))
    req = Request(server + path, data=data.encode(), headers={
        **({"Authorization": f"Bearer {token}"} if token else {}), "Content-Type": "application/json"
    }, method="POST")
    try:
        with build_opener(*handlers).open(req, timeout=15) as response:
            return json.loads(response.read(4096))
    except HTTPError as error:
        raise ServerRejected(error.code) from None
    except URLError:
        raise ValueError("Could not reach the server over the configured connection") from None


@contextmanager
def state_db(directory):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "posix" and directory.stat().st_mode & 0o077:
        raise ValueError("Collector state directory requires permissions 0700")
    path = directory / "state.db"
    fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    os.close(fd)
    if os.name == "posix" and path.stat().st_mode & 0o077:
        raise ValueError("Collector state database requires permissions 0600")
    connection = sqlite3.connect(path, timeout=30)
    connection.row_factory = sqlite3.Row
    try:
        with connection:
            connection.execute("""CREATE TABLE IF NOT EXISTS identity (
                slot INTEGER PRIMARY KEY CHECK (slot=1), server TEXT, credential TEXT,
                source_secret TEXT, sequence INTEGER DEFAULT 0)""")
            connection.execute("CREATE TABLE IF NOT EXISTS queue (sequence INTEGER PRIMARY KEY, payload TEXT)")
            yield connection
    finally:
        connection.close()


def fleet_report(args, key, sequence):
    secret = bytes.fromhex(key)

    def identity(source):
        path = str(source.root.resolve() / source.relative)
        return hmac.new(secret, path.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()

    def opaque(domain, data):
        return hmac.new(secret, domain.encode() + b"\0" + data, hashlib.sha256).hexdigest()
    report = {"schema_version": VERSION, "scan_id": str(uuid.uuid4()), "sampled_at": now(),
              "sequence": sequence, "collector_version": COLLECTOR_VERSION,
              "policy": digest("builtin-v1"), "status": "failed", "sources": [], "findings": []}
    try:
        policy_parts = ["builtin-v1"]
        hosts, hashes, packages, retention = audit.soc_policy(args)
        inspect_state = getattr(args, "inspect_local_state", False)
        require_codex_policy = getattr(args, "require_local_codex_policy", False)
        if hosts or hashes or packages or inspect_state or require_codex_policy:
            policy_parts.append(packed({"allowed_hosts": sorted(hosts), "allowed_code": sorted(hashes),
                                        "allowed_packages": sorted(packages),
                                        "inspect_local_state": inspect_state, "retention_days": retention,
                                        "require_local_codex_policy": require_codex_policy}))
        depth = getattr(args, "discover_depth", 0)
        if args.config:
            policy_parts.append(packed({"required_harnesses": sorted(harness for harness, _ in args.config)}))
        if depth or args.workspace_only or getattr(args, "exclude_dir", []):
            policy_parts.append(packed(dict(depth=depth, workspace_only=args.workspace_only,
                                            exclude=sorted(getattr(args, "exclude_dir", [])))))
        for path in args.rules:
            with path.open("rb") as handle:
                contents = handle.read(audit.MAX_BYTES + 1)
            if len(contents) > audit.MAX_BYTES:
                raise ValueError("Rule pack exceeds 2 MiB")
            policy_parts.append(hashlib.sha256(contents).hexdigest())
        report["policy"] = digest("\n".join(policy_parts))
        snapshot = audit.scan(args, audit.load_packs(args), identity, opaque)
        report["discovery"] = snapshot["discovery"]
        sources = {source["id"]: source for source in snapshot["sources"]}
        for source in sources.values():
            public = {name: source[name] for name in ("key", "harness", "scope", "status", "controls")}
            public["file"] = ("Explicit configuration" if source["scope"].startswith("Explicit")
                              else "Environment configuration" if source["scope"] == "Environment path"
                              else source["file"])
            if "revision" in source:
                public["revision"] = source["revision"]
            report["sources"].append(public)
        for finding in snapshot["findings"]:
            entry = dict(finding, source=sources[finding["source"]]["key"])
            subject = entry.pop("subject", entry["field"])
            entry["key"] = digest(packed([entry["source"], entry["rule"], subject]))
            report["findings"].append(entry)
        report["findings"] = list({finding["key"]: finding for finding in report["findings"]}.values())
        report["status"] = ("empty" if not report["sources"] else
                            "partial" if any(s["status"] == "Unreadable" for s in report["sources"])
                            else "complete")
        if report["discovery"]["truncated"] or report["discovery"]["inaccessible"]:
            report["status"] = "partial"
        report["sampled_at"] = now()
        validate(report)
        if len(packed(report).encode()) > MAX_BODY:
            raise ValueError("Report exceeds maximum size")
    except (OSError, ValueError, RuntimeError):
        report.pop("discovery", None)
        report.update(status="failed", sources=[], findings=[])
    return report


def run(args):
    with state_db(args.state) as db:
        db.execute("BEGIN IMMEDIATE")
        identity = db.execute("SELECT * FROM identity").fetchone()
        if args.device_server or args.certificate:
            if not (args.device_server and args.certificate):
                raise ValueError("Supply both --device-server and --certificate")
            server = origin(args.device_server)
            if identity is None:
                result = post(server, "/device/enroll", None, "{}", args.certificate)
                endpoint = str(uuid.UUID(result["endpoint_id"]))
                db.execute("INSERT INTO identity VALUES(1,?,?,?,?)",
                           (server, "device:" + endpoint, protect(secrets.token_hex(32), args.keyring), result["sequence"]))
                identity = db.execute("SELECT * FROM identity").fetchone()
                print("Managed collector ID " + endpoint)
            if identity["server"] != server or not identity["credential"].startswith("device:"):
                raise ValueError("State belongs to another server or enrollment mode")
        elif identity is None or identity["credential"].startswith("device:"):
            raise ValueError("Enroll first or provide device parameters")
        if args.keyring and not identity["source_secret"].startswith("vault:"):
            raise ValueError("Existing state does not use a keyring")
        sequence = identity["sequence"] + 1
        report = fleet_report(args, reveal(identity["source_secret"]), sequence)
        db.execute("UPDATE identity SET sequence=?", (sequence,))
        db.execute("INSERT INTO queue VALUES (?,?)", (sequence, packed(report)))
        dropped = db.execute("DELETE FROM queue WHERE sequence <= ?", (sequence - QUEUE_SIZE,)).rowcount
        if dropped:
            print(f"Offline queue full. Dropped {dropped} oldest scan(s).", file=sys.stderr)
        db.commit()
        pending = db.execute("SELECT * FROM queue ORDER BY sequence").fetchall()
        rejected = 0
        for row in pending:
            try:
                if args.certificate:
                    response = post(server, "/device/reports", None, row["payload"], args.certificate)
                else:
                    response = post(identity["server"], "/api/v1/reports", reveal(identity["credential"]), row["payload"])
            except ServerRejected as error:
                if error.status not in (400, 409, 413):
                    raise
                rejected += 1
                print(f"Discarding rejected queued scan {row['sequence']}: {error}", file=sys.stderr)
            else:
                if response.get("status") == "collector_upgrade_required":
                    raise ValueError("The fleet requires a newer collector. Reinstall it using the same state directory.")
                if response.get("status") not in ("accepted", "duplicate", "superseded"):
                    raise ValueError("Server did not acknowledge the report")
            db.execute("DELETE FROM queue WHERE sequence=?", (row["sequence"],))
            db.commit()
    print(f"Scan {report['status']}. Sent {len(pending) - rejected} queued report(s).")
    return int(report["status"] != "complete" or rejected > 0 or dropped > 0)



def rotate(directory, grant):
    with state_db(directory) as db:
        db.execute("BEGIN IMMEDIATE")
        identity = db.execute("SELECT server, credential FROM identity").fetchone()
        if identity is None:
            raise ValueError("Enroll this collector first")
        if identity["credential"].startswith("device:"):
            raise ValueError("Rotate managed device certificates through device management")
        db.execute("""CREATE TABLE IF NOT EXISTS pending_rotation (
            slot INTEGER PRIMARY KEY CHECK (slot=1), token TEXT NOT NULL)""")
        protected = identity["credential"].startswith("vault:")
        if not db.execute("SELECT 1 FROM pending_rotation").fetchone():
            db.execute("INSERT INTO pending_rotation VALUES (1,?)", (protect(secrets.token_urlsafe(32), protected),))
        replacement = db.execute("SELECT token FROM pending_rotation").fetchone()["token"]
        db.commit()
        db.execute("BEGIN IMMEDIATE")
        response = post(identity["server"], "/api/v1/rotate", grant, packed({"credential": reveal(replacement)}))
        if response.get("status") != "rotated":
            raise ValueError("Server did not acknowledge credential rotation")
        db.execute("UPDATE identity SET credential=?", (replacement,))
        db.execute("DELETE FROM pending_rotation")
    if protected:
        vault(identity["credential"], delete=True)
    print("Collector credential rotated. Endpoint identity and scan history are preserved.")
    return 0



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, default=DEFAULT_STATE)
    commands = parser.add_subparsers(dest="command", required=True)
    enrollment = commands.add_parser("enroll")
    enrollment.add_argument("--keyring", action="store_true")
    enrollment.add_argument("--server", required=True)
    commands.add_parser("rotate", help="Exchange an administrator rotation grant for a new credential")
    scan = commands.add_parser("run")
    scan.add_argument("--device-server", help="Managed mTLS gateway HTTPS origin")
    scan.add_argument("--certificate", type=Path, help="Protected combined device PEM")
    scan.add_argument("--keyring", action="store_true")
    scan.add_argument("--workspace", type=Path, action="append", required=True)
    scan.add_argument("--workspace-only", action="store_true")
    scan.add_argument("--config", nargs=2, metavar=("HARNESS", "FILE"), action="append", default=[])
    scan.add_argument("--rules", type=Path, action="append", default=[])
    audit.add_soc_options(scan)
    args = parser.parse_args()
    try:
        if args.command == "run":
            return run(args)
        if args.command == "rotate":
            token = os.getenv("HARNESS_ROTATION_TOKEN") or sys.stdin.readline(100).strip()
            if not TOKEN.fullmatch(token):
                raise ValueError("Supply a rotation grant through stdin or HARNESS_ROTATION_TOKEN")
            return rotate(args.state, token)
        server = origin(args.server)
        token = os.getenv("HARNESS_ENROLLMENT_TOKEN") or sys.stdin.readline(100).strip()
        if not TOKEN.fullmatch(token):
            raise ValueError("Supply an enrollment token through stdin or HARNESS_ENROLLMENT_TOKEN")
        with state_db(args.state) as db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM identity").fetchone():
                raise ValueError("State is already enrolled. Use a new state path to enroll again.")
            secret = protect(secrets.token_hex(32), args.keyring)
            response = post(server, "/api/v1/enroll", token, "{}")
            credential = response.get("credential", "")
            if not TOKEN.fullmatch(credential):
                raise ValueError("Server response omitted the collector credential")
            try:
                endpoint = str(uuid.UUID(response.get("endpoint_id", "")))
            except (AttributeError, TypeError, ValueError):
                raise ValueError("Server response omitted the collector ID") from None
            db.execute("INSERT INTO identity (slot, server, credential, source_secret) VALUES (1,?,?,?)",
                       (server, protect(credential, args.keyring), secret))
        print("Collector enrolled. ID " + endpoint)
        return 0
    except (OSError, ValueError, sqlite3.Error) as error:
        print(f"Collector error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
