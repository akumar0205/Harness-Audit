# Operate a Harness Audit fleet

The live fleet tracks one organization per deployment. Choose [Cloudflare Workers and D1](../cloudflare/README.md#live-fleet-on-workers-and-d1) to host the live API and dashboard on Cloudflare, or use the self-hosted PostgreSQL and OIDC stack below. A self-hosted fleet can use an internal HTTPS hostname or [Cloudflare Tunnel](../cloudflare/README.md#live-fleet-with-cloudflare-tunnel). Device management and per-user collector enrollment apply to both backends. Use the collector hostname from the deployment you choose.

See [collector 0.4 operations](operations.md) for device certificates, native builds, discovery limits, policy assignments, triage roles, and alert forwarding.

## Evaluate on localhost

From the repository root, run:

```sh
docker compose up --build
```

Open `http://127.0.0.1:8090`. The demo seeds two collectors from checked-in fixtures, including a stale collector. It uses a local SQLite volume and grants the local browser administrator access. Use synthetic data here. To run the same demo without Docker, run `python3 -m fleet.server demo` with Python 3.11+.

## Deploy with PostgreSQL and OIDC

1. Choose a DNS hostname that points to the Docker host. The included Caddy configuration terminates HTTPS and routes browser requests through OAuth2 Proxy. Register an OIDC web client with redirect URI `https://YOUR_HOST/oauth2/callback`. Create a dedicated SOC viewer group, restrict login to that group and your verified email domain, and configure the identity provider to send the group claim. Administrators must also be on the admin email allowlist.
2. Copy `deploy/.env.example` to `.env.production` with mode 0600. Set the hostname, OIDC issuer and client credentials, exact viewer group in `HARNESS_VIEWER_GROUP`, and comma-separated administrator emails. The example expects a `groups` claim and requests the `groups` scope by default. Use `OIDC_GROUPS_CLAIM` and `OIDC_SCOPE` when your provider uses different values. Keep PKCE S256 and nonce verification enabled. Generate unique database and gateway secrets using `openssl rand -hex 32` for each. Use a URL-safe database password because the Compose file interpolates it into a connection URI. Generate a cookie key with the OAuth2 Proxy method below.

   ```sh
   python3 -c 'import base64,os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())'
   ```

3. Start the production stack from the project root.

   ```sh
   docker compose --env-file .env.production -f compose.production.yaml up --build -d
   ```

4. Sign in to the public hostname. Verify an approved viewer can read the dashboard and an administrator can create an enrollment. In a signed-out browser, verify the dashboard redirects to OIDC, rejects a same-domain user outside the SOC group, and rejects collector requests without a credential. Keep the app, database, and identity proxy on the Compose networks. Only Caddy publishes ports.

The sample requires a compatible OIDC provider with verified email claims and a hostname on which Caddy can obtain a TLS certificate. Adapt the gateway for an existing internal PKI if needed. [Caddy reverse proxy](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy) · [OAuth2 Proxy options](https://oauth2-proxy.github.io/oauth2-proxy/configuration/overview/)

## Enroll and schedule a collector

In **Collectors**, create an enrollment under a descriptive label. Copy the one-use, 15-minute token into a secure channel. Run the following under the intended developer account and supply the token through standard input. A provisioner can supply it through `HARNESS_ENROLLMENT_TOKEN` instead.

```sh
python3 collector.py enroll --server https://audit.example.org
python3 collector.py run --workspace /path/to/workspace
```

To distribute one file, run `python3 deploy/package_collector.py` and use `python3 dist/harness-audit.pyz` in place of `python3 collector.py`. Repeat `--workspace` for additional roots or supply `--config HARNESS FILE` for additional settings. The collector inherits the current account’s access and reads files without starting the harness. Use a distinct enrolled state directory for each user or machine-level job. On Linux and macOS, the default state directory and database require modes 0700 and 0600. Protect `state.db` as an enrollment secret.

- On Linux, adapt the [systemd user units](../deploy/endpoint/) to the local Python and workspace paths. Install them under the user's `~/.config/systemd/user/` and run `systemctl --user daemon-reload` followed by `systemctl --user enable --now harness-audit.timer`.
- On macOS, fill the absolute paths in the [LaunchAgent example](../deploy/endpoint/org.harnessaudit.collector.plist). Install it under the user’s `~/Library/LaunchAgents/` and load it with `launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/org.harnessaudit.collector.plist`.
- On Windows, enroll and run under the intended account with `py -3.11`. For a pilot, create a [Task Scheduler task](https://learn.microsoft.com/en-us/powershell/module/scheduledtasks/new-scheduledtask?view=windowsserver2025-ps) that runs only when that user is logged on. Set the program to the full path to `python.exe` and the arguments to `"C:\Tools\HarnessAudit\harness-audit.pyz" run --workspace "C:\Work\Project"`. Set a recurring trigger and run the task once to verify a fresh report. Keep the installed executable and collector state under appropriate NTFS access controls. Use separate enrollment and scheduled tasks for each required user context.
- The next scheduled invocation retries queued reports. The queue retains at most 168 snapshots. Permanent invalid-payload responses are logged and discarded so a bad queued scan cannot block a newer one. Authentication or transport failures preserve the queued report.
- To rotate a credential, select **Rotate credential** for the existing collector, then run `python3 collector.py rotate` against that collector’s existing state. Supply the 15-minute grant through standard input or `HARNESS_ROTATION_TOKEN`. The former credential stops working when rotation succeeds. The endpoint ID, scan sequence, and source identities stay the same. If a response is lost, retry with the same grant. Revoke only when retiring a collector or ending its access immediately.

## Roll out with device management

Use Intune, Jamf, or another endpoint management tool to install a pinned collector package and configure the schedule. Before assigning it, verify that a pilot device can reach the **live fleet HTTPS origin** from its normal network. For Workers, use the [dedicated collector hostname](../cloudflare/README.md#live-fleet-on-workers-and-d1). For a self-hosted fleet behind Cloudflare, follow the [Tunnel and authentication guide](../cloudflare/README.md#live-fleet-with-cloudflare-tunnel) before enrolling.

A device-level install can stage the package in an administrator-owned directory. Enrollment and scans run under each developer account you intend to cover, with a separate enrollment and private collector state per account. Device-management installation status verifies the package is present. A fresh, complete scan in the fleet verifies the collector is reporting its expected sources.

1. **Prepare the package.** Deploy or upgrade the fleet server first. Build the zipapp with `python3 deploy/package_collector.py` and record its SHA-256 digest, or [verify a published release](#verify-a-release-and-rehearse-rollback) when available. Include the zipapp, the required Python 3.11+ runtime or an explicit runtime prerequisite, and the scheduler configuration. Pin absolute paths to Python and the zipapp. Configure workspace roots for your pilot group and include any required settings locations via `--config HARNESS FILE`.
2. **Assign the package to a pilot group.** Use a device-level install to stage shared files. Detect installation by checking the installed package version or digest. Register the recurring task under the intended developer account and use that account for the first scan. On shared devices, repeat for each required developer account. A scan waiting for sign-in should appear as a coverage gap until the intended account has submitted a fresh report.
3. **Enroll each collector.** For a pilot, have a fleet administrator issue a separate token in **Collectors** after the device is ready. Deliver it to the intended developer through an approved secure channel. The developer runs the [enrollment command](#enroll-and-schedule-a-collector) and supplies the token on standard input. Tokens are single-use and expire after 15 minutes. Keep them out of package files, shared script arguments, scheduler definitions, and management logs.
4. **Verify reporting before expanding.** Run the scheduled job and check for a complete report with the expected user and workspace sources. Record the collector ID alongside the device asset ID and account scope in your inventory. [Reconcile against device management](#reconcile-against-device-management) to catch devices where the package installed but the collector never enrolled or stopped reporting.
5. **Maintain and retire.** Replace the zipapp at the same path on upgrade and preserve the existing state directory. For a departing user or retired device, disable the recurring job, revoke the collector in the fleet dashboard, and remove its local state through your endpoint process. On shared devices, remove the installed package after the last scheduled collector is retired.

### Microsoft Intune on Windows

Wrap the zipapp and installer as an Intune Win32 app and assign it to a small device group. Use **System** install behavior for staging shared files and set a detection rule that checks the installed artifact or package version. Provision the scheduled task separately in the intended user's context using the [Windows scheduler setup](#enroll-and-schedule-a-collector). Verify both sign-in and task execution on a pilot Windows device. [Microsoft Intune Win32 app deployment](https://learn.microsoft.com/en-us/intune/app-management/deployment/add-win32)

### Jamf Pro on macOS

Package the zipapp and any required runtime using your standard macOS packaging process. Add the package to your Jamf distribution point and scope an installation policy to pilot Macs. Use your user-context provisioning to install the [LaunchAgent template](../deploy/endpoint/org.harnessaudit.collector.plist) for each intended account after enrollment. Sign in as that user to verify the job runs and reports. [Jamf Pro package deployment](https://learn.jamf.com/r/en-US/jamf-pro-documentation-current/Package_Deployment)

### Unattended enrollment

Self-hosted fleets can use the [managed certificate gateway](operations.md#managed-devices) for unattended provisioning. Workers and standard deployments use the short-lived grants above. Package distribution and device identity provisioning remain under your MDM administrator's control.

## Verify coverage and triage findings

- Establish expected coverage by running a known-good baseline under the intended user context. The fleet remembers previously observed sources, including unreadable explicit sources. Add required config files with `--config HARNESS FILE` so they count even if missing at the first run. Compare this baseline with endpoint management inventory to account for machines or locations the collector has never seen.
- **Sources scanned / expected** compares successfully scanned files with the baseline. Empty, partial, failed, and legacy unverified scans stay separate. A delayed upload does not refresh the last complete scan. Review **Last upload** separately from the sampled time shown under **View sources**.
- A missing or unassessable source leaves previous findings open. The collector marks a file unassessable when settings used by a rule have unsupported types. Reassessing a source with the same rule policy and finding no match resolves a current finding. If a location was intentionally retired, an administrator can remove it from expected coverage. A changed rule pack can leave findings from the older policy open for review.
- Discovery includes local Claude Code managed settings files and drop-ins. Use explicit required sources for your own baseline. Registry, macOS MDM profile payloads, remote settings, and session overrides require separate verification. [Claude Code managed settings](https://code.claude.com/docs/en/managed-settings)
- Findings start as **Effective setting unverified**. An authorized analyst, engineer or administrator can verify a setting against the harness, account, and session context, then record whether it is active and add a ticket or evidence reference. Verification expires after seven days. It is also cleared when a scan is incomplete, the finding closes, its evidence or rule policy changes, or any observed configuration file for that harness changes. Use references in review notes and keep credentials or config contents out of them.
- Dashboard search, severity, and status filters apply to the server’s whole findings dataset, with 50 results per page. **Export JSON** streams all stored findings, including resolved findings and records from revoked collectors. Handle the export as internal security data.
- The authenticated `GET /api/v1/alerts` feed reports actionable high findings, overdue cases, stale collectors, failed or degraded scans, sequence gaps and policy drift. For scheduled monitoring, run the command below on the Docker host and forward its JSON output to your approved monitor. Alert IDs are stable for downstream deduplication. The optional flag returns exit code 1 when there are active alerts.

  ```sh
  docker compose --env-file .env.production -f compose.production.yaml \
    exec -T app python -m fleet.server alerts --exit-on-alert
  ```

### Reconcile against device management

Export the expected scopes from MDM or your device inventory. Use one CSV row per required collector scope, with the enrollment ID printed by the collector or returned in the dashboard API. Leave the ID blank if a collector has yet to be enrolled.

```csv
asset_id,scope,collector_id
laptop-001,developer,1de61c54-f06e-4a9c-89bb-19ddc42ef917
laptop-002,developer,
```

```sh
docker compose --env-file .env.production -f compose.production.yaml \
  exec -T app python -m fleet.server reconcile --inventory /dev/stdin < devices.csv
```

The command returns JSON and exits with status 1 when a required scope is missing, stale, or unverified, or when an active collector is absent from the inventory. Keep the asset-to-collector mapping in device management and protect the CSV and output as internal data. A covered scope has a fresh, complete report for its known files.

The self-hosted fleet can also compare an EDR or software inventory export using `--observed-harnesses /path/to/observed.csv`. Supply the files at separate paths available inside the application container. The optional CSV uses `asset_id,scope,harness,version` and matches the first two columns to the expected inventory. Use the harness names shown in the dashboard. To flag releases outside your baseline, pass repeatable arguments such as `--approved-version 'OpenCode=2.2.5'` with your approved versions. The JSON includes unsupported harnesses, unmapped or incomplete scopes, harnesses missing from collector sources, and version policy issues. This is a comparison with the supplied inventory and the collector's latest observations.

### Replay finding events

Use `GET /api/v1/finding-events?after=0&limit=100` with an authorized SOC session, or use the server CLI from the Docker host for a SIEM job.

```sh
docker compose --env-file .env.production -f compose.production.yaml \
  exec -T app python -m fleet.server finding-events --after 0 --limit 100
```

Events retain the projected evidence for openings, reopenings, severity and evidence changes, resolutions, and superseded findings. Persist `next_after` only after the destination accepts the page, then pass it as `--after` on the next poll. Use `position` for deduplication in the destination. If the saved cursor is older than `oldest_cursor - 1` or ahead of `latest_cursor`, reconcile against a fleet snapshot before restarting consumption. Event history begins at the migration. Use the current alerts command for stale collectors.

## Maintenance

Back up the database before upgrades or migrations. Upgrade the fleet server before deploying collectors 0.4. Update D1 migrations before switching Worker code. Older servers reject the additional discovery summary. Keep each collector's state directory so its enrollment and source identifiers stay intact. For upgrades from before 0.3, migration 005 clears legacy runtime reviews and marks scan freshness unverified until a complete report using schema v2 arrives. Migration 006 adds collector policy, discovery and case data. When a source is reassessed with the same rule policy, unmatched legacy findings show as superseded. Collectors using schema v1 can report observations during the upgrade, but can no longer resolve findings or mark coverage complete. An endpoint that has sent a version 2 report requires a collector that supports version 2. Store backups encrypted outside the host. Use the service account shown here for the included PostgreSQL deployment.

```sh
docker compose --env-file .env.production -f compose.production.yaml \
  exec -T db pg_dump -U harness -Fc harness > fleet.backup
```

Restore into a separate empty deployment first. Stop the app in that deployment before restoring, then start it and verify enrollment records, scan coverage, and findings. Avoid restoring into a populated production database. Test a restore before relying on the backup.

```sh
docker compose --env-file .env.production -f compose.production.yaml \
  exec -T db pg_restore -U harness --no-owner -d harness < fleet.backup
```

Use a scheduled administration job to prune scan receipts, closed or superseded findings, finding events, expired enrollment grants, and audit history older than the chosen policy window. Active findings and enrolled collector records remain available.

```sh
docker compose --env-file .env.production -f compose.production.yaml \
  exec -T app python -m fleet.server prune --days 90
```

The API exposes `/healthz` on the internal app network for readiness. Logs omit report bodies and credentials. Review stale collectors after rollout or upgrades, and recheck viewer, admin, and collector access after gateway changes.

The [fleet report schema](../schemas/report-v2.json) describes the upload contract. The API additionally checks source references, printable text, scan coverage, and duplicate keys.

## Acceptance before enrolling real endpoints

Run `bash tests/production-smoke.sh` in a checkout with a working Docker daemon. The script creates an isolated test network and verifies the production application image with PostgreSQL, Caddy TLS, OAuth2 Proxy, a synthetic OIDC issuer, role enforcement, and database backup and restore. After it passes, repeat the sign-in and fleet enrollment checks with your organization's actual identity provider and TLS hostname before using real reports.

### Verify a release and rehearse rollback

Once a tagged release is published, download the collector and verify its GitHub build attestation against the approved repository before uploading it to device management.

```sh
gh release download RELEASE_TAG -R OWNER/REPO -p harness-audit.pyz
gh attestation verify harness-audit.pyz --repo OWNER/REPO
```

Record the deployed artifact digest and test enrollment, recurring scans, and credential rotation on pilot devices. [GitHub artifact attestation verification](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations)

Rehearse rollback on a staging copy. Capture a pre-upgrade database backup and the previous server image and collector package. Pause or isolate collector traffic during the rollback rehearsal. Restore the backup into a separate database and start the previous image against it. Keep a copy of the upgraded database for investigation. Verify an existing enrollment can submit a scan through the restored stack. A collector that moved to report v2 needs a compatible server or a coordinated rollback to its previous package. After restoring a database, check SIEM cursor continuity and reconcile from a new snapshot if any events were lost.
