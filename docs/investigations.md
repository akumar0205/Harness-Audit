# Investigate and close a configuration finding

[Try the synthetic Codex investigation](https://harness-audit.dev/demo#finding-CDX-001). The HTML sample and collector JSON use the same fixture scan. Only the HTML adds example asset aliases, an example prior baseline, a case and fleet counts.

## Triage workflow

1. Open a finding and confirm the device, account, configuration scope, setting and owner. Unknown fields need independent inventory. The local report groups observations by source. The fleet links up to 25 other open findings on the same collector and source, including matches outside the visible page.
2. Compare the observed value with its target. **Suggested** comes from the built-in playbook. **Assigned** comes from approved context. Neither a suggested value nor a custom target changes scanner rules. The [fleet policy registry](operations.md#baselines-and-roles) independently checks scan policy fingerprints.
3. Check whether the setting is effective. Review the installed version, managed layers, session overrides and external isolation. Two rules in one file can affect different profiles. A related observation does not establish a shared active session.
4. Confirm scope in the fleet. Counts include open observations on non-revoked collectors across all pages. A collector can have multiple findings. Exception and overdue counts overlap verification states. These counts exclude unseen devices and cannot establish a fleet compliance percentage.
5. Review the latest 12 retained changes, newest first. Timestamps indicate scan observations. They cannot identify a change author or exact edit time. Compare consecutive sanitized values. Evidence may change because another layer changed. Reopened means a previously closed observation returned.
6. Generate a ticket and verify the recipient can see the evidence. Copy the ticket or fix, assign an owner and deadline, and record the reference. After remediation require a fresh complete scan of the same source, compare the active policy and attach verification evidence. A missing file or cleared alert alone does not prove remediation.

Priority uses transparent categories. An active high finding gets priority review when there is a sensitive asset, a reopened observation, linked activity under review, or combined Codex sandbox and approval settings. Coverage gaps prompt revalidation. Deadlines, inactive reviews and accepted exceptions affect triage independently of scanner severity. The default [CIS Control 4](https://www.cisecurity.org/controls/secure-configuration-of-enterprise-assets-and-software) link is a secure configuration reference, not a compliance result.

## Choose what to disclose

**Standard** is the default. Built-in observations use relative labels, safe setting values and categories. Absolute paths, raw commands, service addresses, unapproved arbitrary tool names and identity lookups are unnecessary. Inspect custom rule text separately. Local reports are portable and contain their data even when a finding is collapsed.

**Enterprise** adds approved metadata. For a local report run a standard scan first and identify source IDs in the JSON. Then supply a reviewed file using the same roots and ordering.

```sh
python3 audit.py scan --workspace-only --workspace examples/workspace --json-output report/base.json
python3 audit.py scan --workspace-only --workspace examples/workspace --context context.json --json-output report/enriched.json
```

Example context.json for an illustrative local source numbered 1 follows.

```json
{
  "asset": "eng-042",
  "account": "developer-042",
  "owner": "Developer tooling",
  "group": "Platform engineering",
  "environment": "Development",
  "criticality": "High",
  "versions": {"Codex": "inventory-version"},
  "repositories": {"1": "payments-service"},
  "targets": {"CDX-001": "workspace-write"},
  "controls": {"CDX-001": "DEV-04 · Workspace isolation"}
}
```

Local source IDs are scan-relative. Reconfirm them after any change to discovery or ordering. Keep context files out of version control. Use aliases only. Device fields accept up to 100 characters and mapping values up to 180. Avoid free-form sensitive evidence. Context is included in the local HTML and its JSON export.

For self-hosted and Workers fleets, set HARNESS_CONTEXT to a JSON object keyed by collector UUID. Each value uses the above object format. Replace local numeric repository keys with the corresponding collector source fingerprints from the authenticated inventory. Use stable source keys because workspace ordinals can change. Restart the service or redeploy the Worker after configuration changes. Access to the investigation endpoint follows dashboard viewer access. Keep the registry small enough for host environment limits. Group counts use HARNESS_BASELINES assignments.

**Investigation** can link an independently reviewed EDR observation. The fleet supports a manually supplied evidence reference. No endpoint agent activity is collected automatically. On the selected collector context, add an activity object keyed by finding key with these fields.

| Field | Required value |
| --- | --- |
| evidence_id | Current finding evidence hash from the authenticated overview |
| signal | process_seen, activity_under_review or no_match |
| reference | Internal evidence reference, up to 100 characters |
| observed | Observation time as integer Unix seconds |
| expires | Future Unix seconds, at most seven days after observation |

The reference is omitted when expired or when the evidence hash changes. Refresh an already open page to recheck it. A process observation cannot prove use of a permission. Remove stale context at the source. Users who can read a finding can copy displayed references.

## Fleet delivery

Apply PostgreSQL migration 007 via service startup or D1 migrations through 0003 before rolling out the updated fleet. Keep the existing schema v2 collector endpoint. Older reports may lack new evidence categories until the next upgraded scan. Updating evidence may invalidate previous decisions.

The authenticated GET /api/v1/investigations/{collector_uuid}/{finding_key} returns the selected finding, applicable playbook, projected context, peers, counts and recent changes. Use the link field in high and overdue alerts for dashboard navigation. Configure HARNESS_DASHBOARD_ORIGIN on the forwarder for absolute links. Existing [forwarder instructions](operations.md#integrations) cover checkpointing and destinations.

Jira and ServiceNow creation includes sanitized alert fields, validation and closure guidance. Outbound alerts include the target, file label, field, observed values and existing case or baseline owner. They omit optional account, asset, repository aliases and EDR references. Manually copied investigation tickets can contain those details. Review destination access and preview payloads before enabling delivery. The report itself never sends a ticket.
