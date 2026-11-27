# Harness Audit enterprise implementation plan

Build a public, cloneable GitHub project that security teams can run on their own infrastructure, extend with their own rules, and operate without a hosted Harness Audit account. The first enterprise release should let a team pilot a few endpoints, see which endpoints reported, and take a finding from detection to remediation.

## Starting point

The prototype includes a Python collector for Codex, Claude Code, and OpenCode, declarative JSON rule packs, a standalone HTML report, and static Cloudflare deployment configurations. The collector reads local files on demand and checks the configuration it observes. The enterprise build adds repeatable installation, scheduled collection, authenticated ingestion, a fleet dashboard, and documented operations.

Keep the standalone scanner as a supported deployment mode. It is useful for a single workstation, a repository CI job, or an offline review. The [existing Cloudflare guide](cloudflare/README.md) covers the static site and optional Access-protected snapshots. Use that path for evaluation and static report hosting. The fleet API and database have their own self-hosted deployment.

## Envisioned clone-to-pilot workflow

1. Clone the public repository and run the documented Compose demo. It starts on localhost and seeds synthetic endpoints and findings.
2. Open the dashboard and try searching findings, expanding evidence, and inspecting a stale endpoint. The demo requires Docker Compose and no cloud account.
3. Start the production Compose profile with TLS, persistent storage, and the organization’s OIDC identity provider. Create a short-lived enrollment credential for a pilot endpoint.
4. Install the collector, enroll it, and schedule it under the account whose harness settings it should read. Supply the workspace roots through managed configuration.
5. Confirm the endpoint reports successfully. Change a harmless synthetic fixture, run another scan, and verify the finding opens or resolves in the dashboard.

Document the exact commands and expected results as each workflow lands. Aim for a new evaluator to reach the seeded dashboard from a fresh clone in under ten minutes.

## Architecture

| Component | First release |
| --- | --- |
| Collector | A packaged Python CLI that reuses the current parsers and rules. A task runs periodically, scans configured sources, submits a sanitized snapshot, and exits. Support local HTML and versioned JSON output for standalone and automation use. |
| API | A small Python service with an authenticated report endpoint, endpoint enrollment, and a read API for the fleet dashboard. Ship API and dashboard together as one application container. |
| Storage | PostgreSQL for enrolled endpoints, scan receipts, current findings, and bounded history. Use schema migrations and a documented backup and restore process. |
| Dashboard | One organization per deployment. Views for endpoints, scan coverage, and findings. Show severity, harness, source, observed setting, remediation, and last successful scan. |
| Public site | Keep the static landing page and synthetic demo compatible with Cloudflare Workers Static Assets. Link the public GitHub repository after publication. |

Run the collector under the relevant developer account so it sees user-scoped files. A separately configured machine-level collection job can inspect managed sources that require different permissions. Give containers and scheduled jobs explicit workspace and config paths. Publish exactly which sources are inspected per platform and provide an explicit-file input for unsupported locations.

Start with Linux and macOS scheduling examples for systemd timers and launchd. Add Windows Task Scheduler and service-account coverage before advertising fleet support on Windows. Keep the scanner callable from endpoint management tools, repository CI, and ordinary shell scripts.

## Report and ingestion contract

- Define and publish a versioned JSON schema for the collector payload. Include scan ID, collector and rule versions, timestamps, coverage status, file labels, and normalized findings. Resolve endpoint identity from its enrolled credential on the API.
- Allowlist fields and values at collection time. Keep raw credentials, command arguments, arbitrary setting values, and full paths on the endpoint. Treat inbound reports as untrusted and enforce schema, request size, field length, and record-count limits.
- Make uploads idempotent by endpoint and scan ID. Retry transient errors with backoff and a bounded local queue. Apply snapshots in order so a delayed upload cannot replace newer state.
- Issue a distinct, revocable credential per endpoint at enrollment. Keep enrollment credentials short-lived and out of logs. Scope upload credentials to ingestion for the enrolled endpoint, and document rotation and decommissioning.
- Distinguish successful, partial, failed, and stale scans. Keep prior findings open when a source becomes unreadable or drops out of scope. Resolve a finding only when its source was successfully reassessed and the corresponding rule no longer matches.
- Assign stable finding identities based on the endpoint, rule, and stable source and setting identifiers. Track first and last observed timestamps and resolution state so recurring scans update existing findings.

Start with file-level observations and label them as such. Managed policy, project trust, profiles, environment variables, and invocation flags can affect effective permissions. Expand effective-policy evaluation only where harness version and precedence can be verified with fixtures.

## Security and operation

- Authenticate dashboard users through OIDC. Start with Viewer and Administrator roles. Restrict enrollment, credential revocation, and policy changes to administrators. Audit administrative actions and report exports.
- Require TLS for production, store secrets outside Git, run the application container as a non-root user, and keep the database on the internal network. Keep demo credentials and synthetic seed data confined to local demo mode.
- Treat configs and custom rule packs as untrusted input. Bound parsing, contain filesystem reads, and avoid executing harness commands, hooks, or MCP definitions. Keep rule packs declarative and versioned.
- Recommend a restricted dashboard audience. Reports contain operational details even after redaction. Make retention configurable and document backup encryption, restoration, and deletion of endpoint history.
- Expose readiness and liveness plus counts for uploads accepted, rejected, or retried. Keep logs free of payload contents and credentials. Set a tested pilot sizing target before publishing capacity claims.
- Document upgrades, rollback, rule-pack changes, and endpoint recovery. Exercise backup and restore against a seeded deployment before release.

## Public GitHub repository

Create one independent Git repository rooted at Harness Audit. Move the landing page into it as ordinary source files. The current site lives in a nested Sites checkout, so copy its source and synthetic demo without copying its Git metadata or hosted project identity. Start with a reviewed first commit containing only intended project files. Keep local scan outputs, deployment staging, credentials, and real configuration samples out of the repository and release artifacts.

Proposed layout:

```text
harness-audit/
  collector/             CLI, discovery adapters, packaging
  rules/                 Built-in checks and sample rule packs
  server/                Ingestion API, migrations, dashboard
  schemas/               Versioned report contract
  deploy/
    compose/             Local demo and production profiles
    cloudflare/          Static hosting configurations and guide
    endpoint/            Scheduling and enrollment examples
  site/                  Landing page and synthetic sample report
  examples/              Synthetic fixtures and seeded fleet
  docs/                  Install, upgrade, restore, and threat model
  .github/workflows/     Pull-request checks and release pipeline
  README.md
  LICENSE
  CONTRIBUTING.md
  SECURITY.md
```

Obtain the project owner’s license decision before publishing. In the README, lead with prerequisites, the clone-and-run demo, supported platforms, and two deployment paths. Document how to add a rule, report a vulnerability privately, and open a reproducible issue using synthetic data. Add the public URL to the landing page once the repo is live.

## Build order and release gates

| Milestone | Deliverable | Acceptance check |
| --- | --- | --- |
| 1. Cloneable baseline | Package the collector, preserve static report generation, add schema and example fixtures, and create clean repository structure. | A fresh clone runs the sample scan and rules without secrets or hosted dependencies. Fixtures cover malformed configs, absent files, and secret omission. |
| 2. Fleet pilot | Ship Compose, enrollment, snapshot ingestion, coverage and findings views, and scheduling examples. | Two synthetic endpoints submit scans. A retried upload creates one scan receipt, and failed or stale endpoints remain visible. |
| 3. Production controls | Add OIDC, roles, retention, admin audit events, credential rotation, backup and upgrade guides. | The deployment rejects unauthorized users and revoked collectors, preserves findings after a failed scan, and restores a seeded database from backup. |
| 4. Public release | Complete license and documentation review. Publish the repository, versioned releases, and distributable collector and container artifacts. | Someone outside the project follows the README from a fresh clone and reaches the demo without assistance. Release artifacts include an SBOM, provenance, and verifiable signatures or attestations. |

Run unit, integration, and end-to-end tests on pull requests. Include supported OS runners for the collector, report redaction regressions, and authorization tests for report ingestion and dashboard roles. Protect the default branch, keep workflow credentials narrowly scoped, and publish release artifacts from tagged builds. Treat a Cloudflare static deployment check as independent from the fleet backend release.
