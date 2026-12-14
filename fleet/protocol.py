"""Versioned, bounded report payload shared by collector and server."""
from datetime import datetime, timezone
import hashlib
import json
import re
import uuid

from rules import SEVERITY

VERSION = 2
COLLECTOR_VERSION = "0.4.1"
MAX_BODY = 2 * 1024 * 1024
HEX = re.compile(r"[a-f0-9]{64}")
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def packed(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def integer(value, low=1, high=2**31-1):
    return type(value) is int and low <= value <= high


def string(value, limit):
    return (isinstance(value, str) and 0 < len(value) <= limit
            and all(character.isprintable() for character in value))


def fields(value, names):
    return isinstance(value, dict) and set(value) == set(names.split())


def hex_key(value):
    return isinstance(value, str) and HEX.fullmatch(value) is not None


def sample_time(value):
    if not string(value, 64):
        raise ValueError("Invalid scan timestamp")
    stamp = datetime.fromisoformat(value)
    if stamp.utcoffset() is None:
        raise ValueError("Scan timestamp must include a time zone")
    return int(stamp.timestamp())


def validate(report):
    extra = " discovery" if isinstance(report, dict) and "discovery" in report else ""
    if not fields(report, "schema_version scan_id sequence sampled_at collector_version policy status sources findings" + extra):
        raise ValueError("Invalid report fields")
    if type(report["schema_version"]) is not int or report["schema_version"] not in (1, VERSION):
        raise ValueError("Unsupported schema version")
    try:
        sample_time(report["sampled_at"])
        if str(uuid.UUID(report["scan_id"])) != report["scan_id"]:
            raise ValueError
    except (ValueError, TypeError, AttributeError, OverflowError, OSError):
        raise ValueError("Invalid scan identity or timestamp") from None
    if (not integer(report["sequence"]) or not hex_key(report["policy"])
            or not string(report["collector_version"], 40)):
        raise ValueError("Invalid sequence or policy identifier")
    sources = report["sources"]
    findings = report["findings"]
    status = report["status"]
    if (not isinstance(sources, list) or len(sources) > 500 or not isinstance(findings, list)
            or len(findings) > 3000 or status not in ("complete", "partial", "empty", "failed")
            or (status in ("empty", "failed") and (sources or findings))):
        raise ValueError("Invalid scan coverage")
    discovery = report.get("discovery", {})
    if extra and (not fields(discovery, "roots discovered excluded inaccessible truncated")
                  or not all(integer(count, 0, 100000) for count in discovery.values())
                  or discovery["truncated"] > 1):
        raise ValueError("Invalid discovery summary")
    incomplete = discovery.get("truncated") or discovery.get("inaccessible")
    source_status = {}
    for source in sources:
        source_fields = "key harness scope file status controls"
        if report["schema_version"] == VERSION and isinstance(source, dict) and source.get("status") == "Scanned":
            source_fields += " revision"
        if (not fields(source, source_fields) or not hex_key(source["key"])
                or ("revision" in source and not hex_key(source["revision"]))
                or source["key"] in source_status or not string(source["harness"], 100)
                or not string(source["scope"], 100) or not string(source["file"], 200) or source["status"] not in ("Scanned", "Unreadable")
                or not isinstance(source["controls"], list) or len(source["controls"]) > 200):
            raise ValueError("Invalid source")
        if source["status"] == "Unreadable" and source["controls"]:
            raise ValueError("Unreadable source contains controls")
        if any(not fields(control, "field value") or not string(control["field"], 300)
               or not string(control["value"], 300) for control in source["controls"]):
            raise ValueError("Invalid control")
        source_status[source["key"]] = source["status"]
    if (status == "complete" and (incomplete or "Unreadable" in source_status.values())
            or status == "partial" and not incomplete and "Unreadable" not in source_status.values()):
        raise ValueError("Scan status conflicts with source coverage")
    keys = set()
    for finding in findings:
        if (not fields(finding, "key source rule severity title field why fix")
                or not hex_key(finding["key"]) or finding["key"] in keys
                or not hex_key(finding["source"]) or finding["source"] not in source_status
                or finding["severity"] not in SEVERITY
                or any(not string(finding[field], limit) for field, limit in
                       (("rule", 100), ("title", 300), ("field", 300), ("why", 1000), ("fix", 1000)))):
            raise ValueError("Invalid finding")
        keys.add(finding["key"])
