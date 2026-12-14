"""Persistence for the standalone demo and production PostgreSQL service."""
from contextlib import contextmanager
import json
from pathlib import Path
import secrets
import sqlite3
import time
import uuid

from .investigation import PLAYS, context_for, action_fields
from .operations import case_details, policy_state
from .protocol import digest, packed, sample_time, VERSION

MIGRATIONS = Path(__file__).with_name("migrations")
FINDING_COLUMNS = """SELECT f.key,f.endpoint_id,f.evidence,f.first_seen,f.last_seen,f.resolved_at,f.superseded_at,e.label,
    r.evidence_hash,r.verdict,r.note,r.actor,r.reviewed_at,c.details,c.evidence_id AS case_hash"""
FINDING_RELATION = """ FROM findings f JOIN endpoints e ON e.id=f.endpoint_id
    LEFT JOIN effective_reviews r ON r.endpoint_id=f.endpoint_id AND r.finding_key=f.key
    LEFT JOIN case_state c ON c.endpoint_id=f.endpoint_id AND c.finding_key=f.key"""
OPEN_FINDING = "resolved_at IS NULL AND superseded_at IS NULL"
REVIEW_MAX_AGE = 7 * 86400


class Conflict(ValueError):
    pass


class Unauthorized(ValueError):
    pass


class Session:
    def __init__(self, connection, postgres):
        self.connection = connection
        self.postgres = postgres

    def execute(self, statement, params=()):
        if self.postgres:
            statement = statement.replace("?", "%s")
        return self.connection.execute(statement, params)


class Store:
    def __init__(self, database):
        self.database = database
        self.registry = {}
        self.contexts = {}
        self.postgres = database.startswith(("postgres://", "postgresql://"))

    @contextmanager
    def session(self, write=False):
        if self.postgres:
            import psycopg
            from psycopg.rows import dict_row
            connection = psycopg.connect(self.database, row_factory=dict_row, connect_timeout=5)
        else:
            connection = sqlite3.connect(self.database, timeout=5)
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys = ON")
        try:
            if write and not self.postgres:
                connection.execute("BEGIN IMMEDIATE")
            yield Session(connection, self.postgres)
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    def migrate(self):
        with self.session(write=True) as db:
            if self.postgres:
                db.execute("SELECT pg_advisory_xact_lock(171932158)")
            db.execute("CREATE TABLE IF NOT EXISTS migrations (version TEXT PRIMARY KEY)")
            for path in sorted(MIGRATIONS.glob("*.sql")):
                if db.execute("SELECT 1 FROM migrations WHERE version = ?", (path.stem,)).fetchone():
                    continue
                for statement in path.read_text().split(";"):
                    if statement.strip():
                        db.execute(statement)
                db.execute("INSERT INTO migrations VALUES (?)", (path.stem,))

    @staticmethod
    def _audit(db, actor, action, target, clock):
        db.execute("INSERT INTO audit_events VALUES (?, ?, ?, ?, ?)",
                   (str(uuid.uuid4()), actor, action, target, clock))

    def create_enrollment(self, actor, label):
        clock = int(time.time())
        token = secrets.token_urlsafe(32)
        with self.session(write=True) as db:
            db.execute("DELETE FROM enrollments WHERE expires_at <= ?", (clock,))
            db.execute("INSERT INTO enrollments VALUES (?, ?, ?)", (digest(token), label, clock + 900))
            self._audit(db, actor, "enrollment_created", label, clock)
        return {"token": token, "expires_at": clock + 900}

    def enroll(self, token):
        clock = int(time.time())
        endpoint = str(uuid.uuid4())
        credential = secrets.token_urlsafe(32)
        with self.session(write=True) as db:
            row = db.execute(
                "DELETE FROM enrollments WHERE token_hash = ? AND expires_at > ? RETURNING label",
                (digest(token), clock)).fetchone()
            if row is None:
                raise Unauthorized("Invalid or expired enrollment")
            db.execute("INSERT INTO endpoints (id,label,token_hash,enrolled_at) VALUES (?,?,?,?)",
                       (endpoint, row["label"], digest(credential), clock))
            self._audit(db, endpoint, "endpoint_enrolled", endpoint, clock)
        return {"endpoint_id": endpoint, "credential": credential}

    def provision(self, fingerprint, label):
        """Bind one collector to an independently authenticated client certificate."""
        key = digest("cert:" + fingerprint)
        clock = int(time.time())
        with self.session(write=True) as db:
            endpoint = str(uuid.uuid4())
            added = db.execute("""INSERT INTO endpoints(id,label,token_hash,enrolled_at,managed)
                                VALUES (?,?,?,?,1) ON CONFLICT(token_hash) DO NOTHING""",
                               (endpoint, label, key, clock)).rowcount
            if added:
                self._audit(db, "device-gateway", "device_provisioned", endpoint, clock)
            row = db.execute("SELECT id,last_sequence FROM endpoints WHERE token_hash=? AND revoked_at IS NULL",
                             (key,)).fetchone()
            if not row:
                raise Unauthorized("Device enrollment revoked")
            return {"endpoint_id": row["id"], "sequence": row["last_sequence"]}

    def revoke(self, actor, endpoint):
        clock = int(time.time())
        with self.session(write=True) as db:
            updated = db.execute("UPDATE endpoints SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                                 (clock, endpoint)).rowcount
            if updated:
                self._audit(db, actor, "endpoint_revoked", endpoint, clock)
        return bool(updated)

    def create_rotation(self, actor, endpoint):
        clock = int(time.time())
        token = secrets.token_urlsafe(32)
        with self.session(write=True) as db:
            lock = " FOR UPDATE" if self.postgres else ""
            row = db.execute("SELECT id FROM endpoints WHERE id=? AND revoked_at IS NULL AND managed=0" + lock,
                             (endpoint,)).fetchone()
            if row is None:
                raise ValueError("Active collector not found")
            db.execute("DELETE FROM rotations WHERE endpoint_id=? OR expires_at<=?", (endpoint, clock))
            db.execute("INSERT INTO rotations VALUES (?,?,?,NULL)", (digest(token), endpoint, clock + 900))
            self._audit(db, actor, "rotation_issued", endpoint, clock)
        return {"token": token, "expires_at": clock + 900}

    def rotate(self, grant, replacement):
        clock = int(time.time())
        with self.session(write=True) as db:
            lock = " FOR UPDATE" if self.postgres else ""
            grant_hash, replacement_hash = digest(grant), digest(replacement)
            row = db.execute("SELECT endpoint_id FROM rotations WHERE token_hash=?", (grant_hash,)).fetchone()
            if row is None:
                raise Unauthorized("Invalid or expired rotation grant")
            endpoint = row["endpoint_id"]
            active = db.execute("SELECT token_hash FROM endpoints WHERE id=? AND revoked_at IS NULL" + lock,
                                (endpoint,)).fetchone()
            details = db.execute("SELECT replacement_hash FROM rotations WHERE token_hash=? AND expires_at>?",
                                 (grant_hash, clock)).fetchone()
            if active is None or details is None:
                raise Unauthorized("Invalid or expired rotation grant")
            if details["replacement_hash"] is not None:
                if details["replacement_hash"] != replacement_hash or active["token_hash"] != replacement_hash:
                    raise Unauthorized("Rotation grant already used")
                return {"status": "rotated"}
            db.execute("UPDATE endpoints SET token_hash=? WHERE id=?", (replacement_hash, endpoint))
            db.execute("UPDATE rotations SET replacement_hash=? WHERE token_hash=?",
                       (replacement_hash, grant_hash))
            self._audit(db, endpoint, "credential_rotated", endpoint, clock)
        return {"status": "rotated"}

    @staticmethod
    def _coverage(db, endpoint, report):
        sources = {row["key"]: row for row in report["sources"]}
        for source in sources.values():
            descriptor = dict(source, controls=[])
            db.execute("""INSERT INTO expected_sources VALUES (?,?,?)
                       ON CONFLICT (endpoint_id,source_key) DO UPDATE SET descriptor=excluded.descriptor""",
                       (endpoint, source["key"], packed(descriptor)))
        expected = db.execute("SELECT source_key,descriptor FROM expected_sources "
                              "WHERE endpoint_id=? ORDER BY source_key", (endpoint,)).fetchall()
        for row in expected:
            key = row["source_key"]
            if key not in sources:
                sources[key] = dict(json.loads(row["descriptor"]), status="Not observed")
        scanned = sum(source["status"] == "Scanned" for source in sources.values())
        status = report["status"]
        if status not in ("failed", "partial"):
            status = "empty" if not report["sources"] else "partial" if scanned < len(expected) else "complete"
        return list(sources.values()), scanned, len(expected), status

    def accept(self, token, report, clock=None):
        clock = int(time.time()) if clock is None else clock
        sampled = sample_time(report["sampled_at"])
        if sampled > clock + 300:
            raise ValueError("Scan timestamp is more than five minutes ahead of the server")
        body_hash = digest(packed(report))
        with self.session(write=True) as db:
            lock = " FOR UPDATE" if self.postgres else ""
            endpoint = db.execute("SELECT id, last_sequence, last_sampled, expected_count, inventory, report_version FROM endpoints WHERE token_hash = ? "
                                  "AND revoked_at IS NULL" + lock, (digest(token),)).fetchone()
            if endpoint is None:
                raise Unauthorized("Invalid collector credential")
            endpoint_id = endpoint["id"]
            prior = db.execute("SELECT digest FROM scans WHERE endpoint_id = ? AND scan_id = ?",
                               (endpoint_id, report["scan_id"])).fetchone()
            if prior:
                if prior["digest"] != body_hash:
                    raise Conflict("Scan ID already used with different data")
                return "duplicate"
            if report["schema_version"] < endpoint["report_version"]:
                return "collector_upgrade_required"
            if (report["sequence"] <= endpoint["last_sequence"]
                    or (endpoint["last_sampled"] is not None and sampled < endpoint["last_sampled"])):
                return "superseded"
            if endpoint["expected_count"] is None and endpoint["inventory"]:
                for source in json.loads(endpoint["inventory"]):
                    db.execute("INSERT INTO expected_sources VALUES (?,?,?) ON CONFLICT DO NOTHING",
                               (endpoint_id, source["key"], packed(dict(source, controls=[]))))
            inventory, coverage, expected, status = self._coverage(db, endpoint_id, report)
            if report["schema_version"] < VERSION and status == "complete":
                status = "unverified"
            state = policy_state(self.registry, endpoint_id, report["policy"], report["collector_version"])
            if state not in ("matched", "unmanaged") and status == "complete":
                status = "unverified"
            db.execute("""INSERT INTO scans
                       (endpoint_id,scan_id,sequence,digest,received_at,status,sampled_at)
                       VALUES (?,?,?,?,?,?,?)""",
                       (endpoint_id, report["scan_id"], report["sequence"], body_hash, clock, status, sampled))
            self._apply_findings(db, endpoint_id, report, inventory, status, sampled, clock,
                                 state in ("matched", "unmanaged"))
            db.execute("UPDATE endpoints SET discovery=?,observed_policy=?,sequence_gap=? WHERE id=?",
                       (packed(report.get("discovery")), report["policy"],
                        max(0, report["sequence"] - (endpoint["last_sequence"] or 0) - 1), endpoint_id))
            successful = sampled if status == "complete" else None
            db.execute("UPDATE endpoints SET last_sequence=?,last_received=?,last_sampled=?,"
                       "last_success=COALESCE(?,last_success),scan_status=?,coverage=?,expected_count=?,"
                       "inventory=?,collector_version=?,report_version=? WHERE id=?",
                       (report["sequence"], clock, sampled, successful, status, coverage, expected,
                        packed(inventory), report["collector_version"], report["schema_version"], endpoint_id))
        return "accepted"

    @staticmethod
    def _apply_findings(db, endpoint, report, inventory, status, sampled, received, trusted=True):
        modern = report["schema_version"] == VERSION
        sources = {source["key"]: source for source in report["sources"]}
        observed = {finding["key"] for finding in report["findings"]}
        contexts = {}
        if modern and status == "complete":
            for source in inventory:
                files = contexts.setdefault(source["harness"], [])
                files.append((source["key"], source["scope"], source["revision"]))
            contexts = {harness: digest(packed(sorted(files))) for harness, files in contexts.items()}

        columns = "SELECT key, source, policy, severity, evidence, key_version, resolved_at, superseded_at FROM findings "
        prior = {row["key"]: row for row in db.execute(
            columns + f"WHERE endpoint_id=? AND {OPEN_FINDING}", (endpoint,))}
        # Query historical entries only when their keys appeared in this scan.
        lookup = sorted(observed - prior.keys())
        for offset in range(0, len(lookup), 500):
            keys = lookup[offset:offset + 500]
            placeholders = ",".join("?" for _ in keys)
            prior.update((row["key"], row) for row in db.execute(
                columns + f"WHERE endpoint_id=? AND key IN ({placeholders})", (endpoint, *keys)))
        events = []
        for key, row in prior.items():
            if key in observed or row["resolved_at"] is not None or row["superseded_at"] is not None:
                continue
            reassessed = (trusted and modern and row["policy"] == report["policy"]
                          and sources.get(row["source"], {}).get("status") == "Scanned")
            if reassessed:
                # Legacy ordinal keys cannot safely be matched to a specific configuration entry.
                column, transition = ("resolved_at", "resolved") if row["key_version"] == VERSION else (
                    "superseded_at", "superseded")
                db.execute(f"UPDATE findings SET {column}=? WHERE endpoint_id=? AND key=?",
                           (sampled, endpoint, key))
                events.append((key, transition, row["evidence"]))
            else:
                evidence = json.loads(row["evidence"])
                if evidence.pop("review_context", None):
                    db.execute("UPDATE findings SET evidence=? WHERE endpoint_id=? AND key=?",
                               (packed(evidence), endpoint, key))
            db.execute("DELETE FROM case_state WHERE endpoint_id=? AND finding_key=?", (endpoint, key))
            db.execute("DELETE FROM effective_reviews WHERE endpoint_id=? AND finding_key=?", (endpoint, key))

        for finding in report["findings"]:
            key = finding["key"]
            source = sources[finding["source"]]
            basis = ("filesystem_observation" if finding["rule"] in ("CODE-001", "DATA-001", "DATA-002", "DATA-003", "DATA-004")
                     else "configuration_file")
            evidence = dict(finding, harness=source["harness"], scope=source["scope"], file=source["file"],
                            evidence_basis=basis, effective_status="unverified", rule_policy=report["policy"],
                            controls=[control for control in source["controls"]
                                      if control["field"] == finding["field"]])
            if source["harness"] in contexts:
                evidence["review_context"] = contexts[source["harness"]]
            rendered = packed(evidence)
            row = prior.get(key)
            if row is None:
                events.append((key, "opened", rendered))
            elif row["resolved_at"] is not None or row["superseded_at"] is not None:
                events.append((key, "reopened", rendered))
            elif row["severity"] != finding["severity"]:
                events.append((key, "severity_changed", rendered))
            elif row["evidence"] != rendered:
                events.append((key, "evidence_changed", rendered))
            db.execute("""INSERT INTO findings
                       (endpoint_id,key,source,policy,severity,evidence,first_seen,last_seen,key_version)
                       VALUES (?,?,?,?,?,?,?,?,?)
                       ON CONFLICT (endpoint_id,key) DO UPDATE SET policy=excluded.policy,
                       severity=excluded.severity,evidence=excluded.evidence,key_version=excluded.key_version,
                       last_seen=excluded.last_seen,resolved_at=NULL,superseded_at=NULL""",
                       (endpoint, key, finding["source"], report["policy"],
                        finding["severity"], rendered, sampled, sampled, report["schema_version"]))
            db.execute("DELETE FROM case_state WHERE endpoint_id=? AND finding_key=? AND evidence_id<>?",
                       (endpoint, key, digest(rendered)))
            db.execute("DELETE FROM effective_reviews WHERE endpoint_id=? AND finding_key=? AND evidence_hash<>?",
                       (endpoint, key, digest(rendered)))

        if events:
            # The cursor row lock makes cursor order match commit order across endpoint transactions.
            end = db.execute("UPDATE finding_event_cursor SET position=position+? WHERE slot=1 RETURNING position",
                             (len(events),)).fetchone()["position"]
            for position, (key, transition, evidence) in enumerate(events, end - len(events) + 1):
                db.execute("INSERT INTO finding_events VALUES (?,?,?,?,?,?,?,?)",
                           (position, endpoint, key, report["scan_id"], sampled, received, transition, evidence))

    def _endpoints(self, db, stale_after):
        clock = int(time.time())
        modern = db.execute("SELECT 1 FROM migrations WHERE version='006'").fetchone()
        extra = ("discovery,observed_policy,sequence_gap,managed" if modern else
                 "NULL AS discovery,NULL AS observed_policy,0 AS sequence_gap")
        endpoints = [dict(row) for row in db.execute(
            "SELECT id,label,enrolled_at,revoked_at,last_received,last_sampled,last_success,"
            "scan_status,coverage,expected_count,collector_version," + extra + " FROM endpoints ORDER BY label,id").fetchall()]
        for endpoint in endpoints:
            endpoint["discovery"] = json.loads(endpoint["discovery"] or "null")
            assignment = self.registry.get(endpoint["id"], self.registry.get("default", {}))
            endpoint["assignment"] = assignment
            state = policy_state(self.registry, endpoint["id"], endpoint["observed_policy"], endpoint["collector_version"])
            endpoint["policy_state"] = state
            if state not in ("matched", "unmanaged") and endpoint["scan_status"] == "complete":
                endpoint["scan_status"] = "unverified"
            reference = endpoint["last_success"]
            if reference is None:
                sample = endpoint["last_sampled"]
                enrolled = endpoint["enrolled_at"]
                reference = enrolled if sample is None else min(enrolled, sample)
            endpoint["stale"] = endpoint["revoked_at"] is None and clock - reference > stale_after
        return endpoints

    @staticmethod
    def _finding(row):
        evidence = json.loads(row["evidence"])
        evidence.setdefault("evidence_basis", "configuration_file")
        evidence["effective_status"] = "unverified"
        can_review = bool(evidence.pop("review_context", None)) and row["resolved_at"] is None and row["superseded_at"] is None
        if (can_review and row["reviewed_at"] is not None
                and int(time.time()) - row["reviewed_at"] <= REVIEW_MAX_AGE
                and row["evidence_hash"] == digest(row["evidence"])):
            evidence["effective_status"] = row["verdict"]
            evidence["review"] = {"by": row["actor"], "at": row["reviewed_at"], "note": row["note"]}
        if row["details"] and row["case_hash"] == digest(row["evidence"]):
            evidence["case"] = json.loads(row["details"])
            evidence["case"]["overdue"] = evidence["case"]["due"] <= int(time.time())
        return dict(evidence, evidence_id=digest(row["evidence"]), endpoint_id=row["endpoint_id"], endpoint=row["label"],
                    first_seen=row["first_seen"], last_seen=row["last_seen"], resolved_at=row["resolved_at"],
                    superseded_at=row["superseded_at"], can_review=can_review)

    def endpoints(self, stale_after):
        with self.session() as db:
            return self._endpoints(db, stale_after)

    def overview(self, stale_after, *, page=1, size=50, severity="", state="", query=""):
        filters = ["e.revoked_at IS NULL"]
        params = []
        if severity:
            filters.append("f.severity=?")
            params.append(severity)
        if state == "open":
            filters.extend(("f.resolved_at IS NULL", "f.superseded_at IS NULL"))
        elif state in ("resolved", "superseded"):
            filters.append(f"f.{state}_at IS NOT NULL")
        if query:
            escaped = query.lower().replace("!", "!!").replace("%", "!%").replace("_", "!_")
            filters.append("(LOWER(f.evidence) LIKE ? ESCAPE '!' OR LOWER(e.label) LIKE ? ESCAPE '!')")
            params.extend([f"%{escaped}%"] * 2)
        relation = " FROM findings f JOIN endpoints e ON e.id=f.endpoint_id"
        where = " WHERE " + " AND ".join(filters)
        with self.session() as db:
            endpoints = self._endpoints(db, stale_after)
            high = db.execute("SELECT COUNT(*) AS count" + relation +
                              " WHERE e.revoked_at IS NULL AND f.resolved_at IS NULL AND f.superseded_at IS NULL AND f.severity='high'").fetchone()["count"]
            total = db.execute("SELECT COUNT(*) AS count" + relation + where, params).fetchone()["count"]
            rows = db.execute(FINDING_COLUMNS + FINDING_RELATION + where + """ ORDER BY CASE WHEN f.resolved_at IS NULL AND f.superseded_at IS NULL THEN 0 ELSE 1 END,
                CASE f.severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 WHEN 'low' THEN 2 ELSE 3 END,
                f.last_seen DESC, f.endpoint_id, f.key LIMIT ? OFFSET ?""",
                (*params, size, (page - 1) * size)).fetchall()
        return {"endpoints": endpoints, "findings": [self._finding(row) for row in rows],
                "total": total, "open_high": high, "page": page, "page_size": size}

    def investigation(self, endpoint, key):
        rule = "f.evidence::jsonb->>'rule'" if self.postgres else "json_extract(f.evidence,'$.rule')"
        with self.session() as db:
            row = db.execute(FINDING_COLUMNS + FINDING_RELATION +
                             " WHERE f.endpoint_id=? AND f.key=? AND e.revoked_at IS NULL", (endpoint,key)).fetchone()
            if not row:
                return None
            item = self._finding(row)
            peers = db.execute(f"""SELECT evidence FROM findings WHERE endpoint_id=? AND source=? AND key<>?
                               AND {OPEN_FINDING} ORDER BY key LIMIT 25""", (endpoint,item["source"],key)).fetchall()
            affected = db.execute(FINDING_COLUMNS + FINDING_RELATION + f"""
                                  WHERE e.revoked_at IS NULL AND f.resolved_at IS NULL AND f.superseded_at IS NULL
                                  AND {rule}=?""", (item["rule"],)).fetchall()
            history = db.execute("""SELECT transition,sampled_at,evidence FROM finding_events
                                 WHERE endpoint_id=? AND finding_key=? ORDER BY position DESC LIMIT 12""",
                                 (endpoint,key)).fetchall()
        related = []
        for peer in peers:
            other = json.loads(peer["evidence"])
            related.append({k: other[k] for k in ("key","title","rule","field","severity")})
        timeline = [dict(transition=r["transition"], at=r["sampled_at"],
                         values=[c["value"] for c in json.loads(r["evidence"]).get("controls", [])]) for r in history]
        counts = {"Open findings": len(affected), "Confirmed active": 0, "Confirmed inactive": 0,
                  "Unverified": 0, "Accepted risk": 0, "Overdue": 0}
        for record in affected:
            observation = self._finding(record)
            counts[observation["effective_status"].replace("_", " ").capitalize()] += 1
            case = observation.get("case", {})
            if case.get("overdue"):
                counts["Overdue"] += 1
            elif case.get("state") == "accepted_risk":
                counts["Accepted risk"] += 1
        return dict(item=item, related=related, counts=counts,
                    affected=sorted({r["endpoint_id"] for r in affected}), history=timeline,
                    context=context_for(self.contexts.get(endpoint, {}), item, True),
                    play=PLAYS.get(item["rule"], {}))

    def alerts(self, stale_after):
        with self.session() as db:
            endpoints = self._endpoints(db, stale_after)
            missing = {row["id"] for row in db.execute(
                "SELECT id,inventory FROM endpoints WHERE revoked_at IS NULL AND scan_status IN ('partial','empty')")
                if any(s["status"] == "Not observed" for s in json.loads(row["inventory"] or "[]"))}
            rows = db.execute(FINDING_COLUMNS + FINDING_RELATION + """
                WHERE e.revoked_at IS NULL AND f.resolved_at IS NULL AND f.superseded_at IS NULL
                AND (f.severity='high' OR c.details IS NOT NULL) ORDER BY f.endpoint_id,f.key""").fetchall()
        alerts = []
        by_id = {e["id"]: e for e in endpoints}
        for row in rows:
            finding = self._finding(row)
            case = finding.get("case", {})
            endpoint = by_id[row["endpoint_id"]]
            healthy = endpoint["scan_status"] == "complete" and not endpoint["stale"]
            inactive = healthy and finding["effective_status"] == "confirmed_inactive"
            accepted = healthy and case.get("state") == "accepted_risk" and not case["overdue"]
            kind = "overdue" if case.get("overdue") else "high"
            if kind == "high" and (finding["severity"] != "high" or inactive or accepted):
                continue
            alerts.append(dict(type=kind + "_finding", id=f"{kind}:{row['endpoint_id']}:{row['key']}",
                               endpoint_id=row["endpoint_id"], label=row["label"], rule=finding["rule"],
                               severity=finding["severity"], effective_status=finding["effective_status"],
                               owner=case.get("owner", endpoint["assignment"].get("owner")), ticket=case.get("ticket"),
                               first_seen=row["first_seen"], last_seen=row["last_seen"],
                               **action_fields(finding, context_for(self.contexts.get(endpoint["id"], {}), finding))))
        for e in endpoints:
            if e["revoked_at"]:
                continue
            kinds = []
            if e["stale"]:
                kinds.append("stale_collector")
            if e["scan_status"] in ("failed", "empty", "partial", "unverified"):
                kinds.append("scan_failed" if e["scan_status"] == "failed" else "coverage_degraded")
            if e["policy_state"] not in ("matched", "unmanaged"):
                kinds.append("policy_drift")
            if e["id"] in missing:
                kinds.append("source_missing")
            if e["sequence_gap"]:
                kinds.append("sequence_gap")
            for kind in kinds:
                prefix = "stale" if kind == "stale_collector" else kind
                alerts.append(dict(type=kind, id=prefix + ":" + e["id"], endpoint_id=e["id"], label=e["label"],
                                   last_complete_scan=e["last_success"], status=e["scan_status"],
                                   policy_state=e["policy_state"], sequence_gap=e["sequence_gap"]))
        return alerts

    def save_case(self, actor, data):
        endpoint, key = data["endpoint_id"], data["finding_key"]
        details = case_details(data, actor)
        with self.session(write=True) as db:
            lock = " FOR UPDATE" if self.postgres else ""
            active = db.execute("SELECT id FROM endpoints WHERE id=? AND revoked_at IS NULL" + lock,
                                (endpoint,)).fetchone()
            row = db.execute(f"SELECT evidence FROM findings WHERE endpoint_id=? AND key=? AND {OPEN_FINDING}",
                             (endpoint, key)).fetchone()
            if (not active or not row or digest(row["evidence"]) != data["evidence_id"]
                    or (data["state"] == "accepted_risk" and not json.loads(row["evidence"]).get("review_context"))):
                raise Conflict("Refresh the finding and verify coverage before accepting risk.")
            db.execute("""INSERT INTO case_state VALUES (?,?,?,?) ON CONFLICT(endpoint_id,finding_key)
                          DO UPDATE SET evidence_id=excluded.evidence_id,details=excluded.details""",
                       (endpoint, key, data["evidence_id"], packed(details)))
            self._audit(db, actor, "case_" + data["state"], endpoint + ":" + key, details["updated"])
        return details

    def finding_events(self, after, limit):
        with self.session() as db:
            # Use one snapshot so retention and cursor bounds agree with the returned page.
            if self.postgres:
                db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            else:
                db.execute("BEGIN")
            first = db.execute("SELECT MIN(position) AS position FROM finding_events").fetchone()["position"]
            head = db.execute("SELECT position FROM finding_event_cursor WHERE slot=1").fetchone()["position"]
            rows = db.execute("""SELECT f.position,f.endpoint_id,e.label,f.finding_key,f.scan_id,f.sampled_at,
                                      f.recorded_at,f.transition,f.evidence
                               FROM finding_events f JOIN endpoints e ON e.id=f.endpoint_id
                               WHERE f.position>? ORDER BY f.position LIMIT ?""",
                              (after, limit)).fetchall()
        events = []
        for row in rows:
            event = dict(row)
            event["evidence"] = json.loads(event["evidence"])
            event["evidence"].pop("review_context", None)
            events.append(event)
        return {"events": events, "next_after": events[-1]["position"] if events else after,
                "oldest_cursor": first if first is not None else head + 1,
                "latest_cursor": head}

    def review(self, actor, endpoint, finding, evidence_id, verdict, note):
        clock = int(time.time())
        with self.session(write=True) as db:
            lock = " FOR UPDATE" if self.postgres else ""
            active = db.execute("SELECT id FROM endpoints WHERE id=? AND revoked_at IS NULL" + lock,
                                (endpoint,)).fetchone()
            row = db.execute(f"SELECT evidence FROM findings WHERE endpoint_id=? AND key=? AND {OPEN_FINDING}",
                             (endpoint, finding)).fetchone()
            if (active is None or row is None or evidence_id != digest(row["evidence"])
                    or not json.loads(row["evidence"]).get("review_context")):
                raise Conflict("Finding changed, closed, or lacks complete scan context. Refresh before reviewing it.")
            db.execute("""INSERT INTO effective_reviews VALUES (?,?,?,?,?,?,?)
                ON CONFLICT (endpoint_id,finding_key) DO UPDATE SET evidence_hash=excluded.evidence_hash,
                verdict=excluded.verdict,note=excluded.note,actor=excluded.actor,reviewed_at=excluded.reviewed_at""",
                (endpoint, finding, evidence_id, verdict, note, actor, clock))
            self._audit(db, actor, "effective_setting_reviewed", f"{endpoint}:{finding}", clock)
        return {"status": verdict}

    def retire_source(self, actor, endpoint, source_key):
        with self.session(write=True) as db:
            lock = " FOR UPDATE" if self.postgres else ""
            row = db.execute("SELECT inventory FROM endpoints WHERE id=? AND revoked_at IS NULL" + lock,
                             (endpoint,)).fetchone()
            sources = json.loads(row["inventory"] or "[]") if row else []
            if not any(item["key"] == source_key and item["status"] == "Not observed" for item in sources):
                raise Conflict("Only a source missing from the latest report can be retired.")
            db.execute("DELETE FROM expected_sources WHERE endpoint_id=? AND source_key=?", (endpoint, source_key))
            updated = [item for item in sources if item["key"] != source_key]
            db.execute("UPDATE endpoints SET inventory=?,expected_count=? WHERE id=?",
                       (packed(updated), len(updated), endpoint))
            self._audit(db, actor, "expected_source_retired", f"{endpoint}:{source_key}", int(time.time()))
        return {"status": "retired"}

    def inventory(self, endpoint_id):
        with self.session() as db:
            row = db.execute("SELECT label,last_received,last_sampled,inventory FROM endpoints WHERE id=?",
                             (endpoint_id,)).fetchone()
        if row is None:
            return None
        sources = json.loads(row["inventory"] or "[]")
        for source in sources:
            source.pop("revision", None)
        return {"label": row["label"], "last_received": row["last_received"], "last_sampled": row["last_sampled"],
                "sources": sources}

    def export(self, actor, stale_after):
        with self.session(write=True) as db:
            self._audit(db, actor, "report_exported", "fleet", int(time.time()))
        return self._export_rows(stale_after)

    def _export_rows(self, stale_after):
        with self.session() as db:
            if self.postgres:
                db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            else:
                db.execute("BEGIN")
            yield ('{"endpoints":' + packed(self._endpoints(db, stale_after)) + ',"findings":[').encode()
            statement = FINDING_COLUMNS + FINDING_RELATION + " ORDER BY f.endpoint_id,f.key"
            if self.postgres:
                cursor = db.connection.cursor(name="fleet_export")
                cursor.execute(statement)
            else:
                cursor = db.execute(statement)
            try:
                separator = ""
                for row in cursor:
                    yield (separator + packed(self._finding(row))).encode()
                    separator = ","
            finally:
                cursor.close()
            yield b"]}"

    def prune(self, days):
        clock = int(time.time())
        cutoff = clock - days * 86400
        with self.session(write=True) as db:
            db.execute("DELETE FROM scans WHERE received_at < ?", (cutoff,))
            db.execute("DELETE FROM findings WHERE resolved_at < ? OR superseded_at < ?", (cutoff, cutoff))
            # Keep a contiguous cursor window even if system time moved backward.
            db.execute("""DELETE FROM finding_events WHERE position <
                       COALESCE((SELECT MIN(position) FROM finding_events WHERE recorded_at >= ?),
                                (SELECT position+1 FROM finding_event_cursor WHERE slot=1))""", (cutoff,))
            db.execute("DELETE FROM enrollments WHERE expires_at <= ?", (clock,))
            db.execute("DELETE FROM audit_events WHERE occurred_at < ?", (cutoff,))
            db.execute("DELETE FROM rotations WHERE expires_at <= ?", (clock,))
