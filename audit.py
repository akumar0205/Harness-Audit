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

from rules import BUILTINS, SEVERITY, InvalidSetting, read_rule_pack

MAX_BYTES = 2 * 1024 * 1024
ASSET_DIR = Path(__file__).resolve().parent


@dataclass(frozen=True)
class Source:
    harness: str
    scope: str
    root: Path
    relative: Path
    optional: bool = True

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


def discover(args):
    def at(harness, scope, root, *paths):
        return [Source(harness, scope, root, Path(path)) for path in paths]

    if not args.workspace_only:
        home = Path.home()
        codex = Path(os.environ.get("CODEX_HOME") or home / ".codex").expanduser()
        claude = Path(os.environ.get("CLAUDE_CONFIG_DIR") or home / ".claude").expanduser()
        xdg = Path(os.environ.get("XDG_CONFIG_HOME") or home / ".config").expanduser()
        opencode = xdg / "opencode"
        pi_dir = Path(os.environ.get("PI_CODING_AGENT_DIR") or home / ".pi" / "agent").expanduser()
        yield from at("Pi", "User", pi_dir, "settings.json", "mcp.json")
        yield from at("Codex", "User", codex, "config.toml")
        yield from at("Claude Code", "User", claude, "settings.json")
        yield from at("Claude Code", "User state", home, ".claude.json")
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
        if os.environ.get("OPENCODE_CONFIG"):
            path = Path(os.environ["OPENCODE_CONFIG"]).expanduser()
            yield Source("OpenCode", "Environment path", path.parent, Path(path.name), False)
    for index, workspace in enumerate(args.workspace or [Path.cwd()], 1):
        if not workspace.is_dir():
            raise ValueError(f"Workspace {index} is not a directory")
        scope = f"Workspace {index}"
        yield from at("Codex", scope, workspace, ".codex/config.toml")
        yield from at("Pi", scope, workspace, ".pi/settings.json", ".pi/mcp.json")
        yield from at("Claude Code", scope, workspace, ".claude/settings.json",
                      ".claude/settings.local.json", ".mcp.json")
        yield from at("OpenCode", scope, workspace, "opencode.json", "opencode.jsonc",
                      ".opencode/opencode.json", ".opencode/opencode.jsonc")
    for index, (harness, filename) in enumerate(args.config, 1):
        path = Path(filename).expanduser()
        yield Source(harness, f"Explicit file {index}", path.parent, Path(path.name), False)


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
    sources = []
    findings = []
    seen = set()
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
            config, contents = read_config(source)
            if source.harness in BUILTINS:
                BUILTINS[source.harness](config, source, report, observe)
            for rule in packs.get(source.harness, []):
                rule(config, report, observe)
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
            reason = "Invalid syntax or unsupported input. Supported files are regular TOML, JSON, or JSONC files up to 2 MiB inside their scan root."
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
    return {"schema_version": 1, "generated_at": datetime.now(timezone.utc).isoformat(),
            "sources": sources, "findings": findings,
            "harnesses": list(dict.fromkeys([*BUILTINS, *packs]))}


def write_report(destination, report):
    template = (ASSET_DIR / "dashboard.html").read_text(encoding="utf-8")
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
    scan_parser.add_argument("--output", type=Path, default=Path("report/index.html"))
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
            if output.suffix.lower() != ".html" or any(path.resolve() == output for path in inputs):
                parser.error("Choose an .html output path separate from configuration and rule inputs.")
            if args.json_output:
                json_path = args.json_output.resolve()
                if (json_path.suffix.lower() != ".json" or json_path == output
                        or any(path.resolve() == json_path for path in inputs)):
                    parser.error("Choose a .json output path separate from other inputs and outputs.")
            report = scan(args, packs)
            write_report(args.output, report)
            if args.json_output:
                write_text_atomically(args.json_output, json.dumps(report, indent=2, allow_nan=False) + "\n")
            totals = Counter(finding["severity"] for finding in report["findings"])
            print(f"Report written to {args.output} · {len(report['sources'])} sources · "
                  + " · ".join(f"{totals[level]} {level}" for level in SEVERITY))
            if args.fail_on and any(totals[level] for level in SEVERITY[:SEVERITY.index(args.fail_on) + 1]):
                return 1
    except KeyboardInterrupt:
        return 0
    except (OSError, ValueError, RuntimeError) as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
