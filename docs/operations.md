# Collector 0.4 rollout and SOC operations

Upgrade the fleet first. Apply D1 migrations through 0003 before deploying the Worker. PostgreSQL migrates at application startup. Keep a backup and test restore per the [deployment runbook](enterprise-deploy.md). A 0.4 report includes new discovery fields that older servers reject. Stop scheduled jobs before rolling back either side.

See [investigation context and tickets](investigations.md) before enabling optional enrichment or forwarding alerts.

## Scope and assurance

Run as the intended developer. Start with a small managed group and a known synthetic test repository. For a local test use `python3 audit.py scan --workspace-only --workspace examples --discover-depth 2`. Use the same discovery flags on the scheduled collector.

- Discovery is off by default. Depth 1–8 examines child directories for repository or harness markers inside explicitly approved roots. Use repeated `--exclude-dir NAME` for additional directory basenames. Use dedicated roots, avoid shared drives and review mount points. The scanner skips linked descendants, dependency trees and configuration directories during traversal. Explicit roots and direct source locations are trusted inputs.
- Counters describe roots, additional workspaces, excluded entries, inaccessible directories and truncation. Excluded entries include depth boundaries. A repository without a supported configuration produces no source. Scan limits are 5,000 directories, 50,000 entries, 500 workspaces, 500 sources, 3,000 findings and a 2 MiB payload. A traversal limit or read error degrades coverage. Oversized reports fail. Split large scopes into separate enrolled jobs.
- Complete means the known source set was assessed. Independent inventory is still necessary. Partial, empty and failed collector runs return nonzero. The queue retains 168 snapshots, up to roughly 336 MiB plus SQLite overhead. A sequence gap appears on the next received scan. Poll promptly. Keep scheduler error logs for outages and dropped reports.
- The collector reads selected settings, extension entry points, and optional state metadata. The local database stores queued observations, a per-installation HMAC key and a bearer credential or managed enrollment marker. Use private per-user ACLs. On POSIX use 0700 for the state directory and 0600 for its database. For new enrollments use `enroll --keyring` with an approved Python keyring installation and native macOS Keychain, Windows Vault or Linux Secret Service. The optional dependency is external to the zipapp. Test access in the scheduled session. Keyring errors fail closed. Rotation follows the original storage mode. Existing plaintext installations require fresh enrollment to change storage modes.
- A local process running with the user's privileges may manipulate scan inputs, identity or job execution. Neither a policy hash nor client TLS proves process integrity or effective runtime behavior. Use independent EDR, code signing, filesystem permissions and application controls. Review project trust, runtime flags, managed overrides and provider traffic separately. Never use report submission as a machine compliance attestation.

## Baselines and roles

Use the dashboard's **Scan policy** details on a controlled reference endpoint. Independently verify its collector, arguments, targets, policy packs and enabled checks. Pin that fingerprint in the server environment. Set HARNESS_BASELINES to a JSON object keyed by collector UUID with an optional default. Use single quotes around JSON in a Compose env file.

```sh
HARNESS_BASELINES='{"default":{"policy":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","minimum":"0.4.0","group":"pilot","owner":"endpoint-security"}}'
HARNESS_ANALYSTS=triage@example.org
HARNESS_ENGINEERS=policy@example.org
```

Replace the example digest. The same variable names apply to the Worker. Restart the service after changes. The fingerprint covers policy checks, rule packs, workspace-only selection, discovery settings and required harness types. It intentionally excludes private paths. Check actual roots in device management. The minimum is a numeric major.minor.patch version. Empty registry means unmanaged. Once enabled, missing assignments, drift and older collectors block complete status and generate alerts. A mismatched report cannot clear findings by omission. Service operators own registry changes. Assign a new baseline via reviewed configuration, deploy to a pilot group, then expand only after coverage recovers.

Access requires the normal OIDC group or Cloudflare Access policy. Viewers can read findings. Analysts can verify runtime state and assign cases. Engineers can also accept risk. Administrators retain export, enrollment, retirement and revocation rights. Record ticket references only. A case requires a reason, owner, ticket and future deadline within one year. A new case decision replaces the prior assignment. The audit log records actor, action, target and time. Retain the detailed approval history in your ticket system.

Verification lasts seven days. Evidence changes can clear case and review state. Expired deadlines generate overdue alerts. Fresh complete scans with a valid inactive verdict or unexpired risk acceptance suppress the associated high alert. The open finding count still includes observations. The feed resumes alerting when coverage degrades. Open **SOC activity** for current alerts by group, missing sources and the 50 latest finding changes. Use finding events to follow evidence changes and resolutions. Resolution requires reassessment.

## Managed devices

Optional self-hosted mode uses a separate Caddy gateway. Deploy one distinct TLS client certificate and key per device and account scope through your PKI. Restrict the combined PEM to that account. The collector requires a readable PEM, so the certificate is portable and is not hardware attestation. Use a dedicated client CA. Assign the client leaf SHA-256 fingerprint in lowercase hex without separators to a non-sensitive label.

```sh
HARNESS_DEVICE_HOST=devices.example.org
HARNESS_DEVICE_CA=/absolute/path/to/device-ca.pem
HARNESS_DEVICES='{"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb":"pilot-01"}'
```

Supply a separate random HARNESS_DEVICE_SECRET of at least 32 characters using your deployment secret manager. Keep the app on private Compose networks. The device gateway is the sole trusted producer of certificate headers. Configure trusted server TLS for the device hostname, including ACME validation on the dedicated hostname or a provisioned certificate. The example maps external port 8443 to container port 443. Standard public ACME validation requires separate routing or DNS validation. Validate certificates before assigning devices.

```sh
docker compose --env-file .env.production -f compose.production.yaml -f compose.devices.yaml up -d --build
python3 collector.py run --device-server https://devices.example.org:8443 \
  --certificate /protected/device.pem --workspace /approved/projects --discover-depth 2
```

The first scan provisions the collector through mutual TLS. Later reports also require the approved certificate. Network access is HTTPS POST to /device/enroll and /device/reports. Standard mode uses /api/v1/enroll, /api/v1/reports and /api/v1/rotate. No discovery requests go to model providers. Use a new state directory for replacement certificates, revoke the previous identity, remove the old fingerprint, and update inventory. A new certificate creates a new endpoint history. Workers retain one-time token enrollment.

## Package, update and remove

Build on the target OS using Python 3.11+. The portable package includes only application code and uses a separate Python runtime. `python3 deploy/package_collector.py` emits the zipapp and a CycloneDX file inventory in dist. The SBOM covers bundled files. Inventory Python and the optional keyring dependency separately. Use the [release verification procedure](enterprise-deploy.md#verify-a-release-and-rehearse-rollback). Verify the zipapp digest inside the package before rollout.

| Target | Package command | Managed staging |
| --- | --- | --- |
| Jamf Pro | `python3 deploy/native.py pkg --sign "Developer ID Installer identity" --notary-profile PROFILE` | /Library/HarnessAudit |
| Intune x64 | `python deploy/native.py msi --sign THUMBPRINT` with WiX v4 and signtool | Program Files/HarnessAudit |
| Linux | `python3 deploy/native.py deb` or `rpm` with fpm and target tooling | /opt/harness-audit |

Sign Linux packages in your repository pipeline. Never deploy unsigned development output. Register a user-context job separately. Generate a definition on the target platform, substituting managed absolute paths and the scheduled user's workspace.

```sh
python3 deploy/schedule.py macos --python /usr/local/bin/python3 \
  --package /Library/HarnessAudit/harness-audit.pyz --workspace /approved/projects \
  --certificate /protected/device.pem --device-server https://devices.example.org:8443 \
  > org.harnessaudit.collector.plist
```

Use macos for a per-user LaunchAgent, windows for Task Scheduler XML registered under the target interactive account, or linux with the existing user timer. Validate each generated definition and initial run before expanding. Pin the runtime and zipapp with device controls. For a preflight check, stage deploy/verify_run.py under administrator ownership and add --verifier /absolute/path/to/verify_run.py and --sha256 APPROVED_DIGEST when generating the schedule. It checks the zipapp before each run and stops on mismatch. Keep the runtime, parent directories, launcher and job definition protected to prevent replacement. Roll the digest and package together. Promote builds in rings and halt on drift or missing reports. Preserve state across package upgrades. To uninstall, disable and unregister the job, revoke enrollment and device authorization, remove the managed package, retire database and vault entries under retention policy, and reconcile the scope against inventory.

## Integrations

Use `deploy/inventory.py` with Intune or Jamf exports and a prejoined collector ID column. For Defender or CrowdStrike use a filtered export of coding tools. Preserve unknown tools for investigation. Use stable asset IDs, identical account scope names and exact vendor column headers.

```sh
python3 deploy/inventory.py devices.csv --asset DeviceID --scope Account --collector Collector > expected.csv
python3 deploy/inventory.py software.csv --asset DeviceID --scope Account --software Product --version Version --map 'Codex CLI=Codex' > observed.csv
```

Run [inventory reconciliation](enterprise-deploy.md#reconcile-against-device-management) with both files. These adapters consume exports. They do not query vendor tenants.

Feed one full authenticated alerts snapshot to the forwarder per interval. Protect the checkpoint and use a separate file per destination. Preview uses a separate .preview checkpoint. The first snapshot opens all current alerts. Later runs emit opened, updated and cleared records. Cleared means an alert left the feed, which can also happen after revocation or risk acceptance. Check the finding timeline before closing remediation tickets.

```sh
python3 -m fleet.server alerts | python3 -m fleet.forward --sink splunk --state /protected/hec.db
```

Use the server command in the configured application environment or supply the JSON from GET /api/v1/alerts. For delivery, set HARNESS_SINK_URL to the complete trusted HTTPS endpoint, HARNESS_SINK_AUTH to the full authorization header value when applicable, and add --send. Keep URLs and tokens in secret storage. Reject redirects. Use one poller per destination. Partial delivery followed by retry may produce duplicates. Deduplicate on alert ID and transition. Dry run and verify field mappings before sending any production data.

| Sink | Configuration |
| --- | --- |
| splunk | HEC event URL, Splunk token header. Search `sourcetype="harness:audit" \| stats latest(transition) by id` |
| sentinel | Logs ingestion stream URL including API version, short-lived Bearer token from your identity job, matching DCR columns. Query `HarnessAudit_CL \| summarize arg_max(observed_at, *) by id` |
| jira | Issue creation URL and authorization, HARNESS_JIRA_PROJECT and optional HARNESS_ISSUE_TYPE |
| servicenow | Incident table URL and authorization |
| slack / teams | Approved incoming webhook or workflow URL |
| json / ocsf | Generic JSON or preliminary Detection Finding mapping. Validate against your receiver's schema. |

Ticket sinks only create on opening. They do not synchronize status or write ticket IDs back. Review external destinations for disclosure of endpoint labels, owners and ticket references. No automatic vendor token refresh is bundled.

## Performance and release gates

Run `python3 deploy/benchmark.py` and `bash tests/production-smoke.sh`. A local arm64 macOS run with Python 3.11.14 measured 5, 136 and 535 ms median for 1, 50 and 200 small synthetic repositories across five scans each. At 200 repositories the payload was 151,253 bytes and peak traced allocations were 4,282,283 bytes. Measure real process RSS, battery, disk growth, network overhead, long offline recovery and EDR compatibility on your pilot. Confirm an unapproved device cannot enroll, a revoked identity stays revoked, a missing source degrades coverage and policy drift prevents closure. Verify recovery, exception expiry and downstream deduplication before broad rollout.
