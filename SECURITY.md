# Security policy

Use the repository’s private vulnerability reporting form when it is available. Include the affected version, behavior, and a reproduction using synthetic configuration data. Keep credentials, endpoint paths, and real audit exports out of public issues.

The fleet API assumes its TLS gateway and PostgreSQL service run on restricted networks. Collector credentials can submit reports for their enrolled endpoint. A compromised endpoint can fabricate its own report. Use external endpoint inventory to evaluate coverage and treat reported findings as observations.

The production gateway requires an explicit OIDC SOC group for dashboard access. Administrative actions additionally require an allowlisted identity. Keep the backend isolated from browsers, and let the gateway supply identity headers. A collector bearer credential can be rotated in place through a one-time grant. Configuration findings begin as file observations. Human verification records are time-limited and tied to the evidence and observed configuration layers for that harness. Reports contain collector-keyed fingerprints to detect changes. Raw settings and definition names are kept local.

On Cloudflare Workers, use separate dashboard and collector hostnames. Scope the Cloudflare Access policy to the dashboard and restrict it to the SOC group. The Worker verifies the signed Access assertion against that application's audience and checks an administrator email allowlist for mutations. The collector hostname accepts only the enrollment, report, and rotation POST routes. Those routes use Harness Audit bearer credentials, stored as hashes in D1. Restrict access to the Cloudflare account and handle D1 backups as internal security data.
