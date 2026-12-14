"""Diff complete alert snapshots and emit lifecycle records to a dedicated sink."""
import argparse
import json
import os
from pathlib import Path
import sqlite3
import sys
import time
from urllib.parse import urlsplit
from urllib.request import Request, build_opener

from collector import NoRedirect
from .protocol import now, packed


def payload(sink, event):
    message = f"Harness Audit {event['transition']} · {event['type']} · {event['id']}"
    if sink == "splunk":
        return {"sourcetype":"harness:audit", "event":event}
    if sink == "sentinel":
        return [event]
    if sink in ("jira", "servicenow"):
        message = " · ".join(str(value) for value in ("Harness Audit", event.get("rule",event["type"]),
                             event.get("title"),event.get("label")) if value)[:220]
        origin = os.getenv("HARNESS_DASHBOARD_ORIGIN", "").rstrip("/")
        lines = [f"Alert · {event['id']}"]
        for key in ("severity","effective_status","harness","scope","file","field","observed","baseline",
                    "target","why","fix","validation","owner","ticket","due"):
            value = event.get(key)
            if key == "due" and value:
                value = time.strftime("%Y-%m-%d %H:%M UTC",time.gmtime(value))
            if value:
                lines.append(key.replace("_"," ").title() + " · " + str(value))
        if event.get("link"):
            lines.append("Finding · " + origin + event["link"])
        lines.append("Close after a complete rescan and runtime verification. Attach the evidence reference.")
    if sink == "jira":
        return {"fields":{"project":{"key":os.environ["HARNESS_JIRA_PROJECT"]},
                          "issuetype":{"name":os.getenv("HARNESS_ISSUE_TYPE","Task")}, "summary":message,
                          "description":{"type":"doc","version":1,"content":[
                              {"type":"paragraph","content":[{"type":"text","text":line}]} for line in lines]}}}
    if sink == "servicenow":
        return {"short_description":message, "description":"\n".join(lines), "correlation_id":event["id"]}
    if sink == "slack":
        return {"text":message}
    if sink == "teams":
        return {"type":"message","attachments":[{"contentType":"application/vnd.microsoft.card.adaptive",
                "content":{"type":"AdaptiveCard","version":"1.2","body":[{"type":"TextBlock","text":message,"wrap":True}]}}]}
    if sink == "ocsf":
        return {"category_uid":2, "class_uid":2004, "activity_id": {"opened":1,"updated":2,"cleared":3}[event["transition"]],
                "type_uid":200400 + {"opened":1,"updated":2,"cleared":3}[event["transition"]],
                "time":int(time.time()*1000), "severity_id":4 if event.get("severity")=="high" else 3,
                "metadata":{"version":"1.3.0","product":{"name":"Harness Audit","vendor_name":"Harness Audit"}},
                "finding_info":{"uid":event["id"],"title":message},"unmapped":event}
    return event


def send(sink, body):
    url = os.environ["HARNESS_SINK_URL"]
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        raise ValueError("Expected HTTPS sink")
    headers = {"Content-Type":"application/json"}
    if sink not in ("teams", "slack"):
        headers["Authorization"] = os.environ["HARNESS_SINK_AUTH"]
    request = Request(url, data=packed(body).encode(), headers=headers, method="POST")
    with build_opener(NoRedirect()).open(request, timeout=15) as response:
        if sink == "splunk" and json.loads(response.read(8192)).get("code") != 0:
            raise ValueError("HEC rejected record")


def forward(db, snapshot, sink, deliver):
    alerts = snapshot["alerts"]
    if not isinstance(alerts, list):
        raise ValueError("Expected a complete alerts snapshot")
    current = {item["id"]:packed({k:v for k,v in item.items() if k not in ("last_seen","last_complete_scan")})
               for item in alerts}
    if len(current) != len(alerts):
        raise ValueError("Duplicate alert IDs")
    db.execute("CREATE TABLE IF NOT EXISTS delivery (sink TEXT,id TEXT,body TEXT,PRIMARY KEY(sink,id))")
    with db:
        db.execute("BEGIN IMMEDIATE")
        previous = dict(db.execute("SELECT id,body FROM delivery WHERE sink=?", (sink,)))
        for key in sorted(current.keys() | previous.keys()):
            if previous.get(key) == current.get(key):
                continue
            action = "cleared" if key not in current else "updated" if key in previous else "opened"
            event = dict(json.loads(current.get(key) or previous[key]), transition=action, observed_at=now())
            if sink not in ("jira","servicenow") or action == "opened":
                deliver(payload(sink,event))
            if action == "cleared":
                db.execute("DELETE FROM delivery WHERE sink=? AND id=?", (sink,key))
            else:
                db.execute("INSERT OR REPLACE INTO delivery VALUES (?,?,?)", (sink,key,current[key]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sink", choices="json ocsf splunk sentinel jira servicenow slack teams".split(), default="json")
    parser.add_argument("--state",type=Path,required=True)
    parser.add_argument("--send",action="store_true")
    args = parser.parse_args()
    if not args.send:
        args.state = args.state.with_name(args.state.name + ".preview")
    os.umask(0o077)
    try:
        db = sqlite3.connect(args.state)
        forward(db, json.load(sys.stdin), args.sink,
                (lambda body: send(args.sink, body)) if args.send else (lambda body: print(packed(body),flush=True)))
        db.close()
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error):
        parser.error("Invalid snapshot, state, or sink response. Delivery checkpoint unchanged.")


if __name__ == "__main__":
    main()
