"""Read local harness configuration and emit a portable security report."""
import argparse
import base64
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import partial
import hashlib
import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import tomllib
from urllib.parse import urlsplit

from rules import BUILTINS, SEVERITY, InvalidSetting, destination_checks, package_checks, read_rule_pack

MAX_BYTES = 2 * 1024 * 1024
ASSET_DIR = Path(__file__).resolve().parent


@dataclass(frozen=True)
class Source:
    harness: str
    scope: str
    root: Path
    relative: Path
    optional: bool = True
    kind: str = "config"

    @property
    def label(self):
        if self.harness == "Claude Code" and self.relative.parent == Path("managed-settings.d"):
            return "Managed settings drop-in"
        return self.relative.as_posix()


# Match quoted strings before comments and distinguish trailing commas from string contents.
JSONC_TOKEN = re.compile(r'"(?:\\.|[^"\\])*"|//[^\r\n]*|/\*[\s\S]*?(?:\*/|\Z)|[,}\]]')


def strip_jsonc(content):
    tokens = []
    end = 0
    for match in JSONC_TOKEN.finditer(content):
        tokens.append(content[end:match.start()])
        token = match.group()
        if token.startswith("/*") and not token.endswith("*/"):
            raise ValueError("Unterminated JSONC comment")
        if token.startswith("/"):
            token = " "
        if token in ("}", "]"):
            index = len(tokens) - 1
            while index >= 0 and not tokens[index].strip():
                index -= 1
            if index >= 0 and tokens[index] == ",":
                tokens[index] = ""
        tokens.append(token)
        end = match.end()
    return "".join(tokens) + content[end:]


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate key")
        result[key] = value
    return result


def reject_constant(_):
    raise ValueError("Nonstandard JSON number")


def read_config(source):
    path = (source.root / source.relative).resolve()
    if not path.is_relative_to(source.root.resolve()):
        raise ValueError("Path resolves outside its scan root")
    flags = (os.O_RDONLY | getattr(os, "O_BINARY", 0)
             | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(os.open(path, flags), "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise ValueError("Source is not a regular file")
        content = handle.read(MAX_BYTES + 1)
    if len(content) > MAX_BYTES:
        raise ValueError("Source exceeds 2 MiB")
    raw = content
    content = raw.decode("utf-8-sig")
    suffix = source.relative.suffix.lower()
    if suffix == ".toml":
        config = tomllib.loads(content)
    elif suffix in (".json", ".jsonc"):
        if suffix == ".jsonc" or source.harness == "OpenCode":
            content = strip_jsonc(content)
        config = json.loads(content, object_pairs_hook=unique_keys, parse_constant=reject_constant)
    else:
        raise ValueError("Unsupported format")
    if not isinstance(config, dict):
        raise ValueError("Expected a configuration object")
    return config, raw


def claude_managed_root():
    if sys.platform == "darwin":
        return Path("/Library/Application Support/ClaudeCode")
    if os.name == "nt":
        program_files = os.environ.get("ProgramW6432") or os.environ.get("ProgramFiles", r"C:\Program Files")
        return Path(program_files) / "ClaudeCode"
    return Path("/etc/claude-code")


def codex_managed_root():
    if os.name == "nt":
        return Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "OpenAI" / "Codex"
    return Path("/etc/codex")


def workspace_inventory(args):
    """Enumerate approved trees without walking dependency or linked directories."""
    roots = args.workspace or [Path.cwd()]
    workspaces = list(dict.fromkeys(roots))
    depth = getattr(args, "discover_depth", 0)
    counters = dict(roots=len(workspaces), discovered=0, excluded=0, inaccessible=0, truncated=0)
    if not depth:
        return workspaces, counters
    markers = {".git", ".codex", ".claude", ".pi", ".opencode", ".mcp.json", "opencode.json", "opencode.jsonc"}
    skip = markers | {"node_modules", ".venv", "venv", "__pycache__", "vendor", ".hg", ".svn"}
    skip.update(getattr(args, "exclude_dir", []))
    seen = set()
    from collections import deque
    pending = deque((path.absolute(), 0) for path in workspaces)
    budget = 50000
    while pending:
        path, level = pending.popleft()
        if path in seen:
            continue
        seen.add(path)
        if len(seen) > 5000 or len(workspaces) >= 500:
            counters["truncated"] = 1
            break
        found = False
        try:
            with os.scandir(path) as entries:
                for entry in entries:
                    budget -= 1
                    if budget < 0:
                        counters["truncated"] = 1
                        pending.clear()
                        break
                    if entry.is_symlink() or getattr(entry, "is_junction", lambda: False)():
                        counters["excluded"] += 1
                        continue
                    found |= entry.name in markers
                    if not entry.is_dir(follow_symlinks=False):
                        continue
                    if entry.name in skip or level >= depth or (getattr(entry.stat(follow_symlinks=False), "st_file_attributes", 0) & 1024):
                        counters["excluded"] += 1
                    else:
                        pending.append((Path(entry.path), level + 1))
        except OSError:
            counters["inaccessible"] += 1
        if level and found:
            workspaces.append(path)
            counters["discovered"] += 1
    return workspaces, counters


def discover(args):
    def at(harness, scope, root, *paths, kind="config"):
        return [Source(harness, scope, root, Path(path), kind=kind) for path in paths]

    if not args.workspace_only:
        home = Path.home()
        codex = Path(os.environ.get("CODEX_HOME") or home / ".codex").expanduser()
        claude = Path(os.environ.get("CLAUDE_CONFIG_DIR") or home / ".claude").expanduser()
        xdg = Path(os.environ.get("XDG_CONFIG_HOME") or home / ".config").expanduser()
        opencode = xdg / "opencode"
        pi_dir = Path(os.environ.get("PI_CODING_AGENT_DIR") or home / ".pi" / "agent").expanduser()
        yield from at("Pi", "User", pi_dir, "settings.json", "mcp.json", "models.json", "trust.json")
        yield from at("Pi", "User", pi_dir, "extensions", kind="code")
        yield from at("Codex", "User", codex, "config.toml", "hooks.json")
        managed_codex = codex_managed_root()
        yield from at("Codex", "Managed", managed_codex, "config.toml", "hooks.json")
        yield Source("Codex", "Managed", managed_codex, Path("requirements.toml"),
                     optional=not getattr(args, "require_local_codex_policy", False))
        yield from at("Claude Code", "User", claude, "settings.json")
        claude_state = claude if os.environ.get("CLAUDE_CONFIG_DIR") else home
        yield from at("Claude Code", "User state", claude_state, ".claude.json")
        claude_managed = claude_managed_root()
        yield from at("Claude Code", "Managed", claude_managed, "managed-settings.json", "managed-mcp.json")
        try:
            with os.scandir(claude_managed / "managed-settings.d") as entries:
                drop_ins = sorted(entry.name for entry in entries
                                  if not entry.name.startswith(".") and entry.name.endswith(".json"))
        except FileNotFoundError:
            drop_ins = []
        yield from at("Claude Code", "Managed", claude_managed,
                      *(Path("managed-settings.d") / name for name in drop_ins))

        yield from at("OpenCode", "User", opencode, "opencode.json", "opencode.jsonc")
        yield from at("OpenCode", "User", opencode, "plugin", "plugins", kind="code")
        if sys.platform == "darwin":
            managed = Path("/Library/Application Support/opencode")
        elif os.name == "nt":
            managed = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "opencode"
        else:
            managed = Path("/etc/opencode")
        yield from at("OpenCode", "Managed", managed, "opencode.json", "opencode.jsonc")
        if os.environ.get("OPENCODE_CONFIG_DIR"):
            extra = Path(os.environ["OPENCODE_CONFIG_DIR"]).expanduser()
            yield from at("OpenCode", "Custom directory", extra, "opencode.json", "opencode.jsonc")
            yield from at("OpenCode", "Custom directory", extra, "plugin", "plugins", kind="code")
        if os.environ.get("OPENCODE_CONFIG"):
            path = Path(os.environ["OPENCODE_CONFIG"]).expanduser()
            yield Source("OpenCode", "Environment path", path.parent, Path(path.name), False)
        if getattr(args, "inspect_local_state", False):
            xdg_data = Path(os.environ.get("XDG_DATA_HOME") or home / ".local" / "share").expanduser()
            opencode_data = xdg_data / "opencode"
            yield from at("Codex", "User", codex, "auth.json", kind="credential")
            yield from at("Codex", "User", codex, "sessions", "archived_sessions", "history.jsonl", kind="session")
            yield from at("Claude Code", "User", claude, "projects", "file-history", "history.jsonl", kind="session")
            yield from at("OpenCode", "User", opencode_data, "auth.json", "opencode.db", kind="credential")
            yield from at("Pi", "User", pi_dir, "auth.json", kind="credential")
            yield from at("Pi", "User", pi_dir, "sessions", kind="session")
    for index, workspace in enumerate(workspace_inventory(args)[0], 1):
        if not workspace.is_dir():
            raise ValueError(f"Workspace {index} is not a directory")
        scope = f"Workspace {index}"
        yield from at("Codex", scope, workspace, ".codex/config.toml", ".codex/hooks.json")
        yield from at("Pi", scope, workspace, ".pi/settings.json", ".pi/mcp.json")
        yield from at("Pi", scope, workspace, ".pi/extensions", kind="code")
        yield from at("Claude Code", scope, workspace, ".claude/settings.json",
                      ".claude/settings.local.json", ".mcp.json")
        yield from at("OpenCode", scope, workspace, "opencode.json", "opencode.jsonc",
                      ".opencode/opencode.json", ".opencode/opencode.jsonc")
        yield from at("OpenCode", scope, workspace, ".opencode/plugin", ".opencode/plugins", kind="code")
    for index, (harness, filename) in enumerate(args.config, 1):
        path = Path(filename).expanduser()
        yield Source(harness, f"Explicit file {index}", path.parent, Path(path.name), False)


def add_soc_options(parser):
    parser.add_argument("--discover-depth", type=int, choices=range(0, 9), default=0,
                        help="Search for nested workspaces under supplied roots to this depth")
    parser.add_argument("--exclude-dir", action="append", default=[], help="Skip a directory basename during discovery")
    parser.add_argument("--allow-destination", metavar="HOST", action="append", default=[],
                        help="Check explicit destinations against these exact hostnames (repeatable)")
    parser.add_argument("--allow-code-sha256", metavar="HASH", action="append", default=[],
                        help="Check discovered local extension entry points against these SHA-256 hashes (repeatable)")
    parser.add_argument("--allow-package", metavar="REFERENCE", action="append", default=[],
                        help="Check Pi and OpenCode package declarations against exact references (repeatable)")
    parser.add_argument("--inspect-local-state", action="store_true",
                        help="Inspect common local session and credential stores using filesystem metadata")
    parser.add_argument("--require-local-codex-policy", action="store_true",
                        help="Mark the system Codex requirements file as required coverage")
    parser.add_argument("--max-local-state-days", type=int, metavar="DAYS",
                        help="Flag session files older than this many days (requires --inspect-local-state)")


def soc_policy(args):
    hosts = {host.lower().rstrip(".") for host in getattr(args, "allow_destination", [])}
    hashes = {value.lower() for value in getattr(args, "allow_code_sha256", [])}
    packages = set(getattr(args, "allow_package", []))
    retention = getattr(args, "max_local_state_days", None)
    if getattr(args, "require_local_codex_policy", False) and args.workspace_only:
        raise ValueError("Local Codex policy discovery requires a user-scope scan.")
    if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", host) for host in hosts):
        raise ValueError("Destination allowlist entries must be exact DNS names or IPv4 addresses.")
    if any(not re.fullmatch(r"[a-f0-9]{64}", value) for value in hashes):
        raise ValueError("Extension allowlist entries must be SHA-256 hashes.")
    if any(not value.strip() or len(value) > 2048 for value in packages):
        raise ValueError("Package allowlist entries must be nonempty references up to 2048 characters.")
    if retention is not None and (not 1 <= retention <= 36500 or not getattr(args, "inspect_local_state", False)):
        raise ValueError("Supply 1 to 36500 retention days with --inspect-local-state.")
    return hosts, hashes, packages, retention


def expired_sessions(path, metadata, cutoff):
    if stat.S_ISREG(metadata.st_mode):
        return int(metadata.st_mtime < cutoff)

    def fail(error):
        raise error

    expired = inspected = 0
    for root, directories, files in os.walk(path, onerror=fail, followlinks=False):
        inspected += len(directories) + len(files)
        if inspected > 10000:
            raise ValueError("Session store exceeds the metadata inspection limit")
        for name in files:
            info = (Path(root) / name).lstat()
            if stat.S_ISREG(info.st_mode) and info.st_mtime < cutoff:
                expired += 1
    return expired


def inspect_state(source, path, metadata, retention, report, observe):
    age_count = 0
    if any(part.casefold() in ("cloudstorage", "mobile documents", "dropbox", "onedrive")
           or part.casefold().startswith("onedrive - ") for part in path.absolute().parts):
        report("DATA-004", "review", "Sensitive local state is in a potential sync directory", "Storage location",
               "The store path matches a common cloud-sync folder convention.",
               "Verify whether the store is synced and review who can access the copies.")
    if stat.S_ISLNK(metadata.st_mode):
        report("DATA-002", "review", "Sensitive local state uses a symlink", "Storage location",
               "The effective access and retention depend on the target location.",
               "Review the destination and its access controls on the endpoint.")
    elif not (stat.S_ISDIR(metadata.st_mode) or stat.S_ISREG(metadata.st_mode)):
        raise ValueError("Unsupported state file type")
    else:
        if os.name == "posix":
            mode = stat.S_IMODE(metadata.st_mode)
            observe("POSIX mode", f"{mode:04o}")
            if mode & (0o077 if stat.S_ISDIR(metadata.st_mode) else 0o066):
                report("DATA-001", "review", "Sensitive local state grants group or other access", "POSIX mode",
                       "Mode bits grant access beyond the owner. Directory traversal and ACLs also affect who can reach the data.",
                       "Verify effective access and restrict the store to the intended account.")
        if source.kind == "session" and retention is not None:
            cutoff = datetime.now(timezone.utc).timestamp() - retention * 86400
            try:
                age_count = expired_sessions(path, metadata, cutoff)
            except FileNotFoundError as error:
                raise ValueError("Session store changed during inspection") from error
            if age_count:
                observe("Files older than retention target", age_count)
                report("DATA-003", "medium", "Local session files exceed retention target", "File modification time",
                       "Files in this store have modification times older than the configured threshold.",
                       "Confirm the retention policy and use the harness-supported cleanup method.")
    return f"{metadata.st_mode}:{age_count}".encode()


def inspect_code(source, path, metadata, hashes, report, observe):
    if not stat.S_ISDIR(metadata.st_mode):
        raise ValueError("Extension directory is not a real directory")
    entries = []
    with os.scandir(path) as directory:
        for index, entry in enumerate(directory):
            if index >= 256:
                raise ValueError("Extension directory exceeds the inspection limit")
            candidate = Path(entry.path)
            if candidate.suffix in (".ts", ".js") and not entry.is_dir(follow_symlinks=False):
                entries.append(candidate)
            elif source.harness == "Pi" and entry.is_dir(follow_symlinks=False):
                entrypoint = candidate / "index.ts"
                if entrypoint.exists() or entrypoint.is_symlink():
                    entries.append(entrypoint)
    if not entries:
        return b"[]"
    observe("Local extension entry points", len(entries))
    fingerprints = []
    total = 0
    for entry in sorted(entries):
        fingerprint = None
        if not entry.is_symlink() and entry.resolve().is_relative_to(path.resolve()):
            flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
            try:
                with os.fdopen(os.open(entry, flags), "rb") as handle:
                    info = os.fstat(handle.fileno())
                    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
                        raise ValueError("Unsupported extension entry point")
                    content = handle.read(MAX_BYTES + 1)
            except FileNotFoundError as error:
                raise ValueError("Extension directory changed during inspection") from error
            total += len(content)
            if len(content) > MAX_BYTES or total > 8 * MAX_BYTES:
                raise ValueError("Extension directory exceeds the byte limit")
            fingerprint = hashlib.sha256(content).hexdigest()
        fingerprints.append((entry.relative_to(path).as_posix(), fingerprint))
    unapproved = sum(fingerprint not in hashes for _, fingerprint in fingerprints)
    if unapproved:
        evidence = (f"{unapproved} entry point(s) do not match the supplied allowlist."
                    if hashes else "The harness can load these local extension entry points.")
        report("CODE-001", "medium" if hashes else "review", "Local extension entry points require review",
               "Local extension directory", evidence,
               "Review the entry points and their dependencies locally. Compare entry-point hashes with approved versions.")
    return json.dumps(fingerprints).encode()


def load_packs(args):
    packs = {}
    for path in args.rules:
        harness, rules = read_rule_pack(path)
        packs.setdefault(harness, []).extend(rules)
    unknown = {harness for harness, _ in args.config} - BUILTINS.keys() - packs.keys()
    if unknown:
        raise ValueError("Each explicit file requires a built-in harness name or matching rule pack.")
    return packs


def scan(args, packs, source_identity=None, opaque=None):
    allowed_hosts, allowed_hashes, allowed_packages, retention = soc_policy(args)
    sources = []
    findings = []
    seen = set()
    import copy
    args = copy.copy(args)
    args.workspace, discovery = workspace_inventory(args)
    args.discover_depth = 0
    for source in discover(args):
        key = (source.harness, (source.root / source.relative).absolute())
        if key in seen:
            continue
        seen.add(key)
        row = {"id": len(sources) + 1, "harness": source.harness,
               "scope": source.scope, "file": source.label, "controls": []}
        if source_identity is not None:
            row["key"] = source_identity(source)
        sources.append(row)

        observations = []

        def report(rule, severity, title, field, why, fix, subject=None):
            finding = dict(rule=rule, severity=severity, title=title,
                           source=row["id"], field=field, why=why, fix=fix)
            if opaque is not None and subject is not None:
                finding["subject"] = opaque("subject", json.dumps(subject).encode())
            observations.append(finding)

        def observe(field, value):
            row["controls"].append({"field": field, "value": str(value)})

        try:
            if source.kind == "config":
                config, contents = read_config(source)
                if source.harness in BUILTINS:
                    BUILTINS[source.harness](config, source, report, observe)
                    if allowed_hosts:
                        destination_checks(config, source, allowed_hosts, report)
                    if allowed_packages:
                        package_checks(config, source, allowed_packages, report)
                for rule in packs.get(source.harness, []):
                    rule(config, report, observe)
            else:
                path = source.root / source.relative
                if not path.parent.resolve().is_relative_to(source.root.resolve()):
                    raise ValueError("Path resolves outside its scan root")
                metadata = path.lstat()
                if source.kind == "code":
                    contents = inspect_code(source, path, metadata, allowed_hashes, report, observe)
                else:
                    contents = inspect_state(source, path, metadata, retention, report, observe)
        except FileNotFoundError:
            if source.optional:
                sources.pop()
                continue
            reason = "The requested file could not be found."
        except PermissionError:
            reason = "The current account could not read the configuration."
        except OSError:
            reason = "The configuration could not be opened."
        except InvalidSetting:
            reason = "A setting used by the scanner has an unsupported value shape."
        except (ValueError, RuntimeError):
            reason = ("Invalid syntax or unsupported configuration input inside the scan root."
                      if source.kind == "config" else "Unsupported local artifact, target, or inspection limit.")
        else:
            row["status"] = "Scanned"
            if opaque is not None:
                row["revision"] = opaque("source:" + row["key"], contents)
            findings.extend(observations)
            continue
        row.update(status="Unreadable", controls=[])
        report("SCAN-001", "medium", "Configuration could not be assessed", "File",
               reason, "Check the source file and its settings against the harness schema, then rescan.")
        findings.append(observations[-1])
    findings.sort(key=lambda finding: SEVERITY.index(finding["severity"]))
    return {"schema_version": 1, "discovery": discovery, "generated_at": datetime.now(timezone.utc).isoformat(),
            "sources": sources, "findings": findings,
            "harnesses": list(dict.fromkeys([*BUILTINS, *packs]))}


def enrich_report(report, context=None):
    from fleet.investigation import PLAYS, context_for
    sources = {s["id"]: s for s in report["sources"]}
    for index, finding in enumerate(report["findings"], 1):
        source = sources[finding["source"]]
        finding.setdefault("key", f"row-{index}")
        finding["play"] = PLAYS.get(finding["rule"], {})
        finding["context"] = context_for(context or {}, dict(finding, harness=source["harness"]))
        finding["controls"] = [c for c in source["controls"] if c["field"] == finding["field"]]
    return report


def write_report(destination, report):
    template = (ASSET_DIR / "dashboard.html").read_text(encoding="utf-8")
    for filename in ("actions.css", "actions.js"):
        asset = (ASSET_DIR / "fleet/static" / filename).read_text(encoding="utf-8")
        template = template.replace("/*" + filename + "*/", asset, 1)
    script = template.split("<script>", 1)[1].split("</script>", 1)[0]
    script_hash = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    template = template.replace("__SCRIPT_HASH__", script_hash, 1)
    payload = html.escape(json.dumps(report, ensure_ascii=True, allow_nan=False))
    document = template.replace("<!--REPORT-->", payload, 1)
    write_text_atomically(destination, document)


def write_text_atomically(destination, document):
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists() and not destination.is_file():
        raise ValueError("Report output must be a regular file path")
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=destination.parent,
                                         delete=False) as temporary:
            temporary_path = Path(temporary.name)
            temporary.write(document)
        temporary_path.replace(destination)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


class ReportHandler(BaseHTTPRequestHandler):
    def __init__(self, *args, report):
        self.report = report
        super().__init__(*args)

    def do_HEAD(self):
        self.send_report(False)

    def do_GET(self):
        self.send_report(True)

    def send_report(self, include_body):
        try:
            path = urlsplit(self.path).path
        except ValueError:
            self.send_error(400)
            return
        if path not in ("/", "/index.html"):
            self.send_error(404)
            return
        try:
            body = self.report.read_bytes()
        except OSError:
            self.send_error(404, "Report unavailable")
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        if include_body:
            self.wfile.write(body)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    scan_parser = commands.add_parser("scan", help="Read configuration and generate a dashboard")
    scan_parser.add_argument("--workspace", type=Path, action="append", help="Workspace root, repeatable")
    scan_parser.add_argument("--workspace-only", action="store_true", help="Skip automatic user-scope discovery")
    scan_parser.add_argument("--config", nargs=2, metavar=("HARNESS", "FILE"), action="append", default=[])
    scan_parser.add_argument("--rules", type=Path, action="append", default=[], help="Add JSON rule pack")
    add_soc_options(scan_parser)
    scan_parser.add_argument("--output", type=Path, default=Path("report/index.html"))
    scan_parser.add_argument("--context", type=Path, help="Opt in to approved inventory aliases and policy targets in local reports")
    scan_parser.add_argument("--json-output", type=Path, help="Also write sanitized report JSON")
    scan_parser.add_argument("--fail-on", choices=SEVERITY, help="Exit 1 at this severity or higher after writing report")
    server_parser = commands.add_parser("serve", help="Serve only the generated dashboard")
    server_parser.add_argument("--report", type=Path, default=Path("report/index.html"))
    server_parser.add_argument("--bind", default="127.0.0.1")
    server_parser.add_argument("--port", default=8080, type=int)
    args = parser.parse_args()

    try:
        if args.command == "serve":
            if not args.report.is_file():
                parser.error("Generate a report first with the scan command.")
            with ThreadingHTTPServer((args.bind, args.port), partial(ReportHandler, report=args.report)) as server:
                print(f"Serving dashboard on http://{args.bind}:{server.server_port}", flush=True)
                server.serve_forever()
        else:
            packs = load_packs(args)
            output = args.output.resolve()
            inputs = [source.root / source.relative for source in discover(args)]
            inputs.extend(args.rules)
            context = {}
            if args.context:
                inputs.append(args.context)
                if args.context.stat().st_size > MAX_BYTES:
                    parser.error("Context exceeds 2 MiB")
                context = json.loads(args.context.read_text(encoding="utf-8"), object_pairs_hook=unique_keys)
                if not isinstance(context, dict):
                    parser.error("Context must be a JSON object")
            if output.suffix.lower() != ".html" or any(path.resolve() == output for path in inputs):
                parser.error("Choose an .html output path separate from configuration and rule inputs.")
            if args.json_output:
                json_path = args.json_output.resolve()
                if (json_path.suffix.lower() != ".json" or json_path == output
                        or any(path.resolve() == json_path for path in inputs)):
                    parser.error("Choose a .json output path separate from other inputs and outputs.")
            report = enrich_report(scan(args, packs), context)
            write_report(args.output, report)
            if args.json_output:
                write_text_atomically(args.json_output, json.dumps(report, indent=2, allow_nan=False) + "\n")
            totals = Counter(finding["severity"] for finding in report["findings"])
            print(f"Report written to {args.output} · {len(report['sources'])} sources · "
                  + " · ".join(f"{totals[level]} {level}" for level in SEVERITY))
            discovery = report["discovery"]
            if args.discover_depth:
                print("Workspace discovery · " + json.dumps(discovery, sort_keys=True))
                if discovery["truncated"] or discovery["inaccessible"]:
                    return 2
            if args.fail_on and any(totals[level] for level in SEVERITY[:SEVERITY.index(args.fail_on) + 1]):
                return 1
    except KeyboardInterrupt:
        return 0
    except (OSError, ValueError, RuntimeError) as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
