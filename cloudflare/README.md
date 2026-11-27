# Deploy Harness Audit with Cloudflare

## Choose a deployment

| Goal | What runs on Cloudflare | What to deploy |
| --- | --- | --- |
| Publish the landing page or sample dashboard | Workers Static Assets serve public HTML and sample data. | [Public landing page and sample report](#public-landing-page-and-sample-report) |
| Share a private audit snapshot | Workers Static Assets serve a generated HTML report behind Cloudflare Access. A new snapshot requires another scan and upload. | [Private audit dashboard](#private-audit-dashboard) |
| Collect live findings from devices managed by Intune or Jamf | Cloudflare Tunnel can give managed devices an HTTPS route to your fleet server. | [Live fleet with Cloudflare Tunnel](#live-fleet-with-cloudflare-tunnel) and a self-hosted Harness Audit server with PostgreSQL |
| Run the live fleet on Cloudflare | A Worker serves the dashboard and collector API. D1 stores fleet data. | [Live fleet on Workers and D1](#live-fleet-on-workers-and-d1) |

The two static deployments work on the Cloudflare Free plan and can use `workers.dev`. Their URLs serve HTML snapshots. The collector's `enroll --server` argument requires the HTTPS origin of the live fleet API. [Static asset billing](https://developers.cloudflare.com/workers/static-assets/billing-and-limitations/) · [Workers limits](https://developers.cloudflare.com/workers/platform/limits/)

## Deploy static assets

Run the static deployment commands from the Harness Audit project root with Python 3.11+ and Node.js with npm. On first deployment, Wrangler prompts you to authenticate and may prompt you to set up your account’s `workers.dev` subdomain.

## Public landing page and sample report

```sh
npx wrangler@4 deploy --config site/wrangler.jsonc
```

Open the URL printed by Wrangler. This deployment uploads `site/dist/`, which contains the landing page and a synthetic demo. Keep real audit reports in the separate report directory below.

## Private audit dashboard

Use a separate Worker so you can require sign-in across all report URLs. Cloudflare Zero Trust Free supports up to 50 users on the account. [Cloudflare pricing](https://www.cloudflare.com/plans/zero-trust-services/)

1. Deploy a synthetic report first.

   ```sh
   python3 audit.py scan --workspace-only --workspace examples/workspace \
     --output cloudflare/report-dist/index.html
   cp cloudflare/report.headers cloudflare/report-dist/_headers
   npx wrangler@4 deploy --config cloudflare/wrangler.jsonc
   ```

2. Enable Zero Trust on the Free plan. In **Workers & Pages**, open **harness-audit-report → Access → Protect this Worker behind Access**. Select **All traffic** and allow the security team’s approved identities. Keep version URLs disabled as specified in the config. [Cloudflare’s Worker Access setup](https://developers.cloudflare.com/workers/configuration/cloudflare-access/#protect-one-worker)
3. Open the generated URL in a signed-out browser. Verify both `/` and `/index.html` require sign-in or return an access denial. Sign in with an approved account and verify the sample renders. Continue only after both checks pass.
4. Generate a real report to the same local path and redeploy to the protected Worker.

   ```sh
   python3 audit.py scan --workspace /path/to/repo \
     --output cloudflare/report-dist/index.html &&
   npx wrangler@4 deploy --config cloudflare/wrangler.jsonc
   ```

Repeat the last step to refresh the dashboard, and recheck anonymous access after deployment or policy changes. If you change the Worker name or Cloudflare account, repeat the sample-first Access setup for that Worker.

The report directory is excluded from Git. The deployed dashboard is a snapshot of the latest uploaded report. If a report exceeds the 25 MiB per-file limit, scan fewer workspaces into each report or use the included internal hosting option.

## Live fleet on Workers and D1

Use this deployment for a new fleet hosted on Cloudflare. The Worker uses a new D1 database. Existing PostgreSQL fleets retain their own data and credentials. Plan a separate data migration or re-enroll collectors for a fresh D1 fleet.

### Deploy

1. Choose two hostnames in a Cloudflare-managed zone, such as `audit.example.org` for the dashboard and `audit-ingest.example.org` for collectors. In Zero Trust, create a **self-hosted Access application for the dashboard hostname** and allow your SOC group. Record the application audience (AUD) and your team domain. The Worker validates the signed Access assertion and checks an email allowlist for administrator actions. [Cloudflare Access application setup](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/self-hosted-public-app/) · [Access JWT validation](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/validating-json/)
2. From the repo root, sign in to Wrangler, create the D1 database, and copy the Worker template.

   ```sh
   npx --yes wrangler@4.153.0 login
   npx --yes wrangler@4.153.0 d1 create harness-audit-fleet
   cp cloudflare/fleet/wrangler.example.jsonc cloudflare/fleet/wrangler.jsonc
   ```

3. Edit `cloudflare/fleet/wrangler.jsonc`. Set `database_id` to the UUID returned by D1. Update both custom domain routes and their matching HTTPS origins, with no trailing slash. Set `ACCESS_TEAM_ORIGIN` to your `https://<team>.cloudflareaccess.com` origin, `ACCESS_AUDIENCE` to the dashboard application's AUD, and `FLEET_ADMINS` to the comma-separated email addresses allowed to administer the fleet. The example disables `workers.dev` and preview routes.
4. Apply the schema and deploy.

   ```sh
   npx --yes wrangler@4.153.0 d1 migrations apply DB --remote --config cloudflare/fleet/wrangler.jsonc
   npx --yes wrangler@4.153.0 deploy --config cloudflare/fleet/wrangler.jsonc
   ```

5. Sign in at the **dashboard hostname** and issue a collector token from **Collectors**. On a managed pilot device, enroll using the **collector hostname**.

   ```sh
   python3 /path/to/harness-audit.pyz enroll --server https://audit-ingest.example.org
   python3 /path/to/harness-audit.pyz run --workspace /path/to/project
   ```

   The collector hostname serves only the three collector POST routes. Its requests use Harness Audit bearer credentials. Scope browser-based Access and other interactive challenges to the dashboard hostname so background collector requests can reach the API. Verify the dashboard and its assets require sign-in, viewers cannot issue tokens, invalid collector credentials are rejected, and a scheduled scan appears in the dashboard. [Device-management rollout](../docs/enterprise-deploy.md#roll-out-with-device-management)

### Operate and size the fleet

- Start with a pilot and check Workers and D1 analytics before adding devices or increasing the scan frequency. Workers Free and D1 Free have hard usage limits. If a D1 daily limit is reached, requests can fail until the allowance resets, and the collector queues reports for retry up to its local queue limit. [Workers limits](https://developers.cloudflare.com/workers/platform/limits/) · [D1 pricing and Free limits](https://developers.cloudflare.com/d1/platform/pricing/)
- Use the dashboard's authenticated findings event feed at `/api/v1/finding-events` for replay and `/api/v1/alerts` for current high findings and stale collectors. The Worker prunes expired grants and old records daily. The dashboard JSON export is limited to 2,000 findings on Workers. For a full maintenance backup, use [D1 export](https://developers.cloudflare.com/d1/wrangler-commands/#d1-export) and protect it as internal security data.
- Intune or Jamf can install and schedule the collector. Fully unattended enrollment still requires a separate provisioner that supplies a unique, short-lived Harness Audit token per collector. [Unattended enrollment requirements](../docs/enterprise-deploy.md#unattended-enrollment)

## Live fleet with Cloudflare Tunnel

Use this setup when managed devices need to upload reports over the internet. Harness Audit and PostgreSQL run on your infrastructure. Cloudflare Tunnel forwards requests to Caddy on that infrastructure. Endpoint management installs and schedules the collector on each device. The static Workers configuration is optional for this setup. [Cloudflare Tunnel setup](https://developers.cloudflare.com/tunnel/get-started/)

1. **Deploy the fleet.** Follow the [production Compose and OIDC guide](../docs/enterprise-deploy.md#deploy-with-postgresql-and-oidc). Set `HARNESS_HOST` to the hostname devices will use, such as `audit.example.org`. Register the matching OIDC callback at `https://audit.example.org/oauth2/callback`.
2. **Route the hostname to Caddy.** Publish the hostname through Cloudflare Tunnel and point it at the Caddy listener. Keep TLS certificate verification enabled for an HTTPS origin and set the origin server name to match the certificate if necessary. Keep the application service and PostgreSQL private. [Cloudflare origin and routing setup](https://developers.cloudflare.com/tunnel/get-started/) · [Harness Audit gateway config](../deploy/Caddyfile)
3. **Preserve the two authentication flows.** Caddy sends dashboard traffic through OAuth2 Proxy. It sends `POST /api/v1/enroll`, `POST /api/v1/reports`, and `POST /api/v1/rotate` to the fleet API, which checks the applicable Harness Audit bearer credential. Those three routes must be reachable by the collector without a browser login or challenge. A hostname-wide browser-only Access rule would block them. Cloudflare Access service-token authentication on those routes requires a collector change to send Cloudflare's service-token headers. [Cloudflare service-token authentication](https://developers.cloudflare.com/cloudflare-one/access-controls/service-credentials/service-tokens/)
4. **Enroll and verify before expanding.** Set the collector's server to the fleet origin, for example `https://audit.example.org`. From a representative managed device, enroll under the intended developer account, run a scheduled scan, and check for a fresh report in the dashboard. Verify a signed-out browser is challenged for dashboard access and collector requests without a valid bearer credential are rejected. Repeat the pilot for each supported platform and network path. [Device-management rollout](../docs/enterprise-deploy.md#roll-out-with-device-management)

**Unattended enrollment is a separate requirement.** Intune or Jamf can install the package and schedule scans. Today, an administrator issues a one-use, 15-minute token for each collector. A rollout without per-collector human action requires an external provisioner that binds a unique token to the intended device and account and delivers it just before enrollment. Cloudflare provides the network route. Harness Audit issues and validates enrollment credentials. [Unattended enrollment requirements](../docs/enterprise-deploy.md#unattended-enrollment)
