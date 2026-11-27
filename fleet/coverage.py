"""Compare expected collectors from device management with the fleet inventory."""
import csv
import uuid

from .protocol import string


def reconcile(path, endpoints):
    active = {row["id"]: row for row in endpoints if row["revoked_at"] is None}
    assigned = set()
    scopes = set()
    rows = []
    with path.open(encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file, strict=True)
        if reader.fieldnames != ["asset_id", "scope", "collector_id"]:
            raise ValueError("Inventory CSV must have asset_id,scope,collector_id columns")
        try:
            for row in reader:
                if None in row or any(value is None for value in row.values()):
                    raise ValueError(f"Invalid inventory row {reader.line_num}")
                asset, scope, collector = (row[key].strip() for key in reader.fieldnames)
                if not string(asset, 200) or not string(scope, 100) or (asset, scope) in scopes:
                    raise ValueError(f"Missing or duplicate asset scope on inventory row {reader.line_num}")
                scopes.add((asset, scope))
                if collector:
                    try:
                        collector = str(uuid.UUID(collector))
                    except ValueError:
                        raise ValueError(f"Invalid collector ID on inventory row {reader.line_num}") from None
                    if collector in assigned:
                        raise ValueError(f"Duplicate collector ID on inventory row {reader.line_num}")
                    assigned.add(collector)
                endpoint = active.get(collector)
                if endpoint is None:
                    status = "missing"
                elif endpoint["stale"]:
                    status = "stale"
                elif endpoint["scan_status"] != "complete":
                    status = "unverified"
                else:
                    status = "covered"
                rows.append({"asset_id": asset, "scope": scope, "collector_id": collector or None, "status": status})
        except csv.Error:
            raise ValueError(f"Invalid CSV on inventory row {reader.line_num}") from None
    if not rows:
        raise ValueError("Inventory must contain at least one expected asset scope")
    unexpected = sorted(active.keys() - assigned)
    covered = sum(row["status"] == "covered" for row in rows)
    return {"covered": covered, "expected": len(rows), "attention_required": covered != len(rows) or bool(unexpected),
            "asset_scopes": rows, "unexpected_collector_ids": unexpected}
