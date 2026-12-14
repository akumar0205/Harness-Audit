# Harness Audit

A self-hosted configuration audit for Codex, Claude Code, OpenCode, and Pi. The collector reads local configuration files and produces an HTML dashboard with search, severity filters, remediation, a configuration inventory, and JSON export. It requires Python 3.11 or later and uses the standard library.

## Investigate a finding

[Explore the synthetic report](https://harness-audit.dev/demo#finding-CDX-001) or [configure investigation context](docs/investigations.md). Open a finding to compare sanitized evidence with the target, review other observations from the same file, and generate a ticket. Collector 0.4.1 improves evidence for broad permissions and MCP transports. Fleet investigations include retained history and exposure across active collectors.

## Collector 0.4

[Deployment and SOC operations](docs/operations.md) covers bounded workspace discovery, assigned policies, managed enrollment, native package builds, case ownership, alert routing, and rollout tests. Upgrade fleet services and migrations before deploying this collector.

To try nested discovery against the included fixtures, run the following from the repository root.

```sh
python3 audit.py scan --workspace-only --workspace examples --discover-depth 2
```

Discovery is opt-in. Review exclusions and compare known sources with device inventory before treating a scan as complete. In the fleet demo, open **SOC activity** to see alerts by group and recent changes. See the [security review](https://harness-audit.dev/security) for the data boundary and a synthetic report.

## Run the fleet demo

Clone the repository and start the demo with Python 3.11 or later.

```bash
git clone https://github.com/akumar0205/Harness-Audit.git
cd Harness-Audit
python3 -m fleet.server demo
```

Open `http://127.0.0.1:8090`. The demo seeds synthetic findings and a stale collector. To run it with Docker instead, use `docker compose up --build` from the checkout. Keep demo mode on localhost and use it with synthetic data.

The [enterprise deployment guide](docs/enterprise-deploy.md) covers PostgreSQL, OIDC, endpoint enrollment, and scheduled scans. The [device management rollout guide](docs/enterprise-deploy.md#roll-out-with-device-management) covers Intune and Jamf Pro pilots. The [Cloudflare guide](cloudflare/README.md) covers Workers and D1 fleet hosting and static snapshots.

## Run the sample

```bash
python3 audit.py scan --workspace-only --workspace examples/workspace
python3 audit.py serve
```

Open http://127.0.0.1:8080 or open `report/index.html` directly in your browser.

## Scan real configurations

```bash
python3 audit.py scan --workspace /path/to/repo --workspace /path/to/another-repo
```

Run under the account whose user configuration you want to inspect. The collector also searches the specified workspaces. With no `--workspace`, the current directory is the workspace. Use `--workspace-only` for repository-only discovery, `--config HARNESS FILE` for additional files, and `--output PATH.html` to select a report destination. Use `--json-output PATH.json` to write sanitized JSON for scripts. `--fail-on high` writes the report and exits with status 1 if the scan finds a high-severity issue. An argument or scan setup error exits with status 2.

| Harness | Automatic discovery | Example checks |
| --- | --- | --- |
| Codex | User and workspace `.codex/config.toml`, honoring `CODEX_HOME` for the user directory | Filesystem sandbox, approval policy, sandbox network access, MCP definitions |
| Claude Code | User `settings.json` under `~/.claude` or `CLAUDE_CONFIG_DIR`, top-level MCP definitions in `~/.claude.json`, plus workspace `.claude/settings.json`, `.claude/settings.local.json`, and `.mcp.json` | Permission modes, broad shell or write allows, shell sandbox, project MCP approvals, hooks |
| OpenCode | User `opencode.json(c)` under the XDG config directory, workspace root and `.opencode` variants, managed system directory, and `OPENCODE_CONFIG` and `OPENCODE_CONFIG_DIR` paths when set | Broad V1 and V2 permission rules, plugins, MCP definitions |
| Pi | User `settings.json` and `mcp.json` in `~/.pi/agent` or `PI_CODING_AGENT_DIR`, plus workspace `.pi/settings.json` and `.pi/mcp.json` | User-level automatic project trust, package and extension declarations, shell overrides, MCP checks and command-backed MCP values |

Built-in rules also flag possible inline credentials in selected environment, header, and provider settings. Review findings identify extensions or settings that call for manual assessment. The report contains relative file labels and ordinal identifiers for entries with arbitrary names. Raw credentials, command arguments, and endpoint URLs stay on the scanning host.

The scan is a local snapshot. Managed policy, trust, environment settings, CLI flags, and version-specific precedence can change what applies at runtime. Discovery includes local Codex requirements and hooks, Claude Code managed settings and drop-ins, Pi model and saved trust configuration, and local OpenCode and Pi extension entry points. OpenCode MCP checks support both the legacy layout and V2's `mcp.servers`. Pass additional configuration files or custom locations explicitly. The scanner does not launch harnesses, resolve substitutions, fetch remote settings, or validate the full vendor schema. One scan can cover multiple workspaces for the current user and explicitly supplied files.

### V2 security checks

The built-in checks now review Codex permission profiles and writable roots, Claude Code sandbox fallback and exclusions, and outside-directory permissions in OpenCode V2 configuration. OpenCode V2 MCP entries receive the same transport and inline-credential checks as legacy entries. Pi's saved trust decisions warrant review when they authorize project resources without a fresh prompt.

Use the same optional policy flags with `audit.py scan` or `collector.py run`:

| Flag | Checks |
| --- | --- |
| `--allow-destination HOST` | Compare explicit model, MCP, and supported telemetry endpoints with exact approved hostnames. Repeat for each approved hostname. |
| `--allow-package REFERENCE` | Compare OpenCode and Pi package declarations with exact approved references. Repeat for each reference, using pinned versions or commits where supported. |
| `--allow-code-sha256 HASH` | Compare discovered local extension entry points with approved SHA-256 hashes. Repeat for each approved hash. Imported dependencies require separate review. |
| `--require-local-codex-policy` | Mark the system Codex requirements file as a required source on devices where it should exist. |
| `--inspect-local-state` | Check common credential and session stores for POSIX mode exposure, symlinks, and likely sync locations. The collector reads metadata for these stores. |
| `--max-local-state-days DAYS` | With local-state inspection enabled, flag session artifacts by modification time against the given retention target. |

```sh
python3 audit.py scan --workspace /path/to/repo \
  --allow-destination models.example.org \
  --allow-destination mcp.example.org \
  --inspect-local-state --max-local-state-days 30
```

Destination checks cover supported explicit URL fields. Runtime-only overrides, implicit provider destinations, and network traffic require separate verification. Local-state checks report filesystem metadata and leave credential and transcript contents on the endpoint. Teams with an EDR or software inventory export can [compare observed harnesses against collector coverage](docs/enterprise-deploy.md#reconcile-against-device-management).

## Host the dashboard

The generated HTML is self-contained. Publish it to an internal static host with TLS and access control, or use the included Docker image behind an authenticated reverse proxy. Keep the default loopback binding for local access. The built-in server provides only the report and has no authentication.

Use [Cloudflare Free for private report snapshots](cloudflare/README.md#choose-a-deployment). For live reporting from Intune- or Jamf-managed devices, deploy the [Workers and D1 fleet](cloudflare/README.md#live-fleet-on-workers-and-d1) or the [self-hosted PostgreSQL fleet](docs/enterprise-deploy.md#deploy-with-postgresql-and-oidc). [Cloudflare Tunnel](cloudflare/README.md#live-fleet-with-cloudflare-tunnel) can route devices to a self-hosted fleet.

```bash
docker build -t harness-audit .
docker run --rm --read-only --cap-drop ALL \
  --user "$(id -u):$(id -g)" \
  -p 127.0.0.1:8080:8080 \
  --mount "type=bind,src=$PWD/report,dst=/report,readonly" \
  harness-audit
```

Run the scanner again to refresh the report. It replaces the HTML atomically, and the server reads the current file on each request. The container needs access only to the output directory. On a remote host, transfer the generated HTML into the report directory and give the serving account read access.

## Enterprise pilot scope

Start with explicitly selected accounts and workspaces. The collector inherits the permissions of the account that runs it. For a recurring pilot, run the same scan command from an existing scheduler in the target user's context and save each account's report to a distinct path. Review report access and retention with the team that owns the internal host.

The standalone dashboard displays one scan snapshot. The fleet dashboard adds authenticated report ingestion and last-seen tracking. Run it through the [enterprise deployment guide](docs/enterprise-deploy.md).

## Add a harness or organization rule

Write a JSON rule pack using [examples/rules.json](examples/rules.json). Each rule has an ID, severity (`high`, `medium`, `low`, or `review`), a path of nested keys, a title, an explanation, and a remediation. Add an optional scalar `equals` for an exact typed match. Omitting it matches any present value. Scope the rule pack to a built-in harness to apply it to discovered files, or name a new harness and pass its configuration explicitly. Use TOML, JSON, or JSONC inputs. Rule metadata is displayed in the report.

```bash
python3 audit.py scan --workspace-only --workspace examples/workspace \
  --rules examples/rules.json \
  --config "Example Harness" examples/workspace/.example/config.json
```

## License

Harness Audit source code and project documentation are licensed under the [Apache License 2.0](LICENSE).

## Vendor references

- [Codex configuration](https://learn.chatgpt.com/docs/config-file/config-reference)
- [Claude Code settings](https://code.claude.com/docs/en/settings) and [MCP](https://code.claude.com/docs/en/mcp)
- [OpenCode configuration](https://opencode.ai/docs/config/) and [permissions](https://opencode.ai/docs/permissions/)

Pi checks use the documented settings and MCP files. Review saved trust decisions, extension implementations, and effective runtime behavior separately. [Pi configuration](https://github.com/earendil-works/pi/blob/main/packages/coding-agent/docs/configuration.md) · [Pi security guidance](https://github.com/earendil-works/pi/blob/main/packages/coding-agent/docs/security.md)
