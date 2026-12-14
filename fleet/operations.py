"""Operator-owned policy assignments. Endpoint labels are never authorization inputs."""
import re
import time
from .protocol import hex_key, string, integer, fields


def version(value):
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}", value):
        return tuple(map(int, value.split(".")))
    return ()


def validate_registry(registry):
    if not isinstance(registry, dict):
        raise ValueError("Expected policy registry object")
    for key, item in registry.items():
        if (not isinstance(item, dict) or not hex_key(item.get("policy"))
                or not version(item.get("minimum", "0.0.0"))
                or not string(item.get("group", "default"), 100)
                or not string(item.get("owner", "unassigned"), 100)
                or not re.fullmatch(r"default|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", key)):
            raise ValueError("Invalid policy assignment")
    return registry


def policy_state(registry, endpoint, policy, collector):
    item = registry.get(endpoint, registry.get("default"))
    if not item:
        return "unassigned" if registry else "unmanaged"
    if policy != item["policy"]:
        return "drift"
    if version(collector) < version(item.get("minimum", "0.0.0")):
        return "upgrade_required"
    return "matched"


def valid_case(data):
    return (fields(data, "endpoint_id finding_key evidence_id state owner ticket reason due")
            and string(data["endpoint_id"], 36) and hex_key(data["finding_key"]) and hex_key(data["evidence_id"])
            and data["state"] in ("investigating", "assigned", "pending_verification", "accepted_risk")
            and string(data["owner"], 100) and string(data["ticket"], 100) and string(data["reason"], 300)
            and integer(data["due"], int(time.time()) + 1, int(time.time()) + 365 * 86400))


def case_details(data, actor):
    return dict({k: data[k] for k in ("owner", "ticket", "reason", "state", "due")},
                actor=actor, updated=int(time.time()))
