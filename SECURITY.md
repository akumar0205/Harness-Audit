# Security policy

Use the repository’s private vulnerability reporting form when it is available. Include the affected version, behavior, and a reproduction using synthetic configuration data. Keep credentials, endpoint paths, and real audit exports out of public issues.

The fleet API assumes its TLS gateway and PostgreSQL service run on restricted networks. Collector credentials can submit reports for their enrolled endpoint. A compromised endpoint can fabricate its own report. Use external endpoint inventory to evaluate coverage and treat reported findings as observations.

The production gateway requires an explicit OIDC SOC group for dashboard access. Administrative actions additionally require an allowlisted identity. Keep the backend isolated from browsers, and let the gateway supply identity headers. A collector bearer credential can be rotated in place through a one-time grant. Configuration findings begin as file observations. Human verification records are time-limited and tied to the evidence and observed configuration layers for that harness. Reports contain collector-keyed fingerprints to detect changes. Raw settings and definition names are kept local.

On Cloudflare Workers, use separate dashboard and collector hostnames. Scope the Cloudflare Access policy to the dashboard and restrict it to the SOC group. The Worker verifies the signed Access assertion against that application's audience and checks role-specific email allowlists for mutations. Analysts can review findings and manage assignments. Engineers can additionally accept time-limited risk. Enrollment, revocation and export require administrator access. The collector hostname accepts only the enrollment, report, and rotation POST routes. Those routes use Harness Audit bearer credentials, stored as hashes in D1. Restrict access to the Cloudflare account and handle D1 backups as internal security data.

## Managed collector boundaries

The optional [self-hosted device gateway](docs/operations.md#managed-devices) requires mutual TLS and a registered certificate fingerprint. Keep the application private, restrict the gateway secret to the two services, and protect the client key. On loss, revoke the collector and remove the fingerprint from the approved inventory. A portable client certificate identifies a credential holder and cannot attest to endpoint integrity.

Use ticket references in case and review notes. Keep optional [investigation context](docs/investigations.md) limited to approved aliases. The report and manually copied tickets can include those aliases. Forwarded alert records include configuration labels, sanitized observed values, targets and remediation text. Protect alert checkpoints, queued reports, backups and outbound integration credentials. Review each destination with synthetic data before enabling delivery. See the [rollout checklist](docs/operations.md#performance-and-release-gates).
