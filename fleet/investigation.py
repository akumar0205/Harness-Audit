"""Build analyst context separately from the collector's untrusted report."""
import json
from pathlib import Path
import time

from .protocol import string, hex_key


PLAYS = json.loads((Path(__file__).parent / "static/playbooks.json").read_text())
ASSET_FIELDS = ("asset", "account", "owner", "group", "environment", "criticality")


def context_for(context, item, investigation=False):
    """Only project the selected asset, source and rule. Never publish an entire registry."""
    if not isinstance(context, dict):
        raise ValueError("Expected a context object")
    result = {}
    for key in ASSET_FIELDS:
        if string(context.get(key), 100):
            result[key] = context[key]
    for group, key, label in (("versions", item["harness"], "version"),
                              ("repositories", str(item["source"]), "repository"),
                              ("targets", item["rule"], "target"), ("controls", item["rule"], "control")):
        table = context.get(group, {})
        if not isinstance(table, dict):
            raise ValueError("Invalid context mapping")
        if string(table.get(key), 180):
            result[label] = table[key]
    if investigation:
        evidence = context.get("activity", {})
        record = evidence.get(item.get("key")) if isinstance(evidence, dict) else None
        now = int(time.time())
        if (isinstance(record, dict) and hex_key(record.get("evidence_id"))
                and record["evidence_id"] == item.get("evidence_id")
                and string(record.get("reference"), 100)
                and type(record.get("observed")) is int and type(record.get("expires")) is int
                and record["observed"] <= now < record["expires"] <= record["observed"] + 604800
                and record.get("signal") in ("process_seen", "activity_under_review", "no_match")):
            result["activity"] = {key: record[key] for key in ("reference","observed","expires","signal")}
    return result


def action_fields(finding, context):
    play = PLAYS.get(finding["rule"], {})
    target = context.get("target") or play.get("target", "Review local policy")
    return dict(title=finding["title"], harness=finding["harness"], file=finding["file"],
                scope=finding["scope"], field=finding["field"], why=finding["why"], fix=finding["fix"],
                observed=[c["value"] for c in finding["controls"]], target=target,
                baseline="Assigned" if "target" in context else "Suggested",
                validation=play.get("verify", "Verify the effective setting and rescan the source."),
                due=finding.get("case", {}).get("due"),
                link="/#finding/" + finding["endpoint_id"] + "/" + finding["key"])
