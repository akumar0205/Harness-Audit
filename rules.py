"""Static configuration checks with allowlisted report values."""
import json
import re
from urllib.parse import urlsplit

SEVERITY = ("high", "medium", "low", "review")
SENSITIVE = re.compile(r"api[_-]?key|token|secret|passw(?:or)?d|authorization|cookie", re.I)
REFERENCE = re.compile(r"(?:Bearer )?(?:\$\{[^{}]+\}|\$[A-Z_][A-Z_0-9]*|\{(?:env|file):[^{}]+\})", re.I)


def mapping(value):
    return value if isinstance(value, dict) else {}


def items(value):
    return value if isinstance(value, list) else []


class InvalidSetting(ValueError):
    """A field used by a rule has an unsupported value shape."""


def setting(config, key, types):
    value = config.get(key)
    if key in config and type(value) not in types:
        raise InvalidSetting
    return value


def object_setting(config, key):
    return setting(config, key, (dict,)) or {}


def scoped(emit, prefix, identity):
    def report(rule, severity, title, field, why, fix, subject=None):
        emit(rule, severity, title, prefix + field, why, fix,
             (*identity, field if subject is None else subject))
    return report


def choice(observe, path, value, allowed):
    if value is not None:
        observe(path, value if value in allowed else "Other configured value")


def named_layers(config, entries, label, namespace, emit):
    yield "", config, emit
    for index, (name, layer) in enumerate(entries.items(), 1):
        if not isinstance(layer, dict):
            raise InvalidSetting
        prefix = f"{label} entry {index} / "
        yield prefix, layer, scoped(emit, prefix, (namespace, name))


def credentials(values, field, emit):
    count = sum(
        bool(value.strip()) and not REFERENCE.fullmatch(value.strip())
        for key, value in mapping(values).items()
        if SENSITIVE.search(key) and isinstance(value, str)
    )
    if count:
        emit("CRED-001", "high", "Possible inline credentials", field,
             f"{count} credential-like field(s) contain literal strings.",
             "Verify these values locally. Move real credentials to a supported secret reference and rotate any that were shared.")


def mcp_servers(config, key, *, opencode=False):
    servers = object_setting(config, key)
    # V1 permits a server literally named "servers". Its own fields identify it.
    nested = servers.get("servers")
    legacy_fields = {"type", "command", "url", "enabled", "environment", "headers", "oauth"}
    if opencode and "servers" in servers and (
        not isinstance(nested, dict)
        or not any(name in legacy_fields and not isinstance(value, dict) for name, value in nested.items())
    ):
        return object_setting(servers, "servers"), True
    return servers, False


def mcp(config, key, emit, observe, *, pi_commands=False, opencode=False):
    servers, v2 = mcp_servers(config, key, opencode=opencode)
    display_key = key + ".servers" if v2 else key
    if key in config:
        observe(display_key, f"{len(servers)} definition(s)")
    for index, (name, server) in enumerate(servers.items(), 1):
        if not isinstance(server, dict):
            raise InvalidSetting
        field = f"{display_key} entry {index}"
        report = scoped(emit, field, (key, name))
        enabled = (setting(server, "disabled", (bool,)) is not True if v2
                   else setting(server, "enabled", (bool,)) is not False)
        if not enabled:
            observe(field, "Disabled in this file")
            continue
        if setting(server, "command", (str, list)):
            observe(field, "Local process")
            report("MCP-001", "review", "Local MCP process configured", "",
                 "The harness can launch a configured local process when this server is enabled and trusted.",
                 "Review the executable, package version, and process permissions before approving the server.")
        url = setting(server, "url", (str,))
        if isinstance(url, str):
            try:
                endpoint = urlsplit(url)
                transport = {"http": "HTTP", "https": "HTTPS"}.get(endpoint.scheme, "Other transport")
                scope = "Loopback" if endpoint.hostname in ("localhost", "127.0.0.1", "::1") else "Non-loopback"
                observe(field, f"{scope} · {transport}")
                if endpoint.scheme == "http" and endpoint.hostname not in ("localhost", "127.0.0.1", "::1"):
                    report("MCP-002", "high", "Remote MCP uses plaintext HTTP", "",
                         "Tool traffic can travel without transport encryption.",
                         "Use an authenticated HTTPS endpoint with certificate validation.")
                if endpoint.username is not None or endpoint.password is not None:
                    report("MCP-003", "high", "MCP URL contains user information", "",
                         "Credentials embedded in URLs can appear in logs and configuration history.",
                         "Remove URL user information and use the harness's supported authentication mechanism.")
            except ValueError:
                observe(field, "Invalid remote URL")
                report("MCP-004", "medium", "MCP URL could not be parsed", "",
                     "The configured endpoint has an invalid URL form.",
                     "Verify the endpoint syntax in the original configuration.")
        for section in ("env", "environment", "headers", "http_headers"):
            values = object_setting(server, section)
            credential_field = f" / {section}"
            if pi_commands and section in ("env", "headers"):
                commands = {name for name, value in values.items()
                            if isinstance(value, str) and value.startswith("!") and value[1:].strip()}
                if commands:
                    observe(field + credential_field, "Command-backed values configured")
                    report("PI-005", "review", "MCP values execute local commands", credential_field,
                           "Pi can run local commands to populate MCP environment or header values.",
                           "Review how the commands resolve credentials and prefer an approved secret reference where possible.")
                    values = {name: value for name, value in values.items() if name not in commands}
            credentials(values, credential_field, report)


def codex(config, source, emit, observe):
    if source.relative.name == "requirements.toml":
        modes = setting(config, "allowed_sandbox_modes", (list,))
        profiles = object_setting(config, "allowed_permission_profiles")
        if modes is not None and any(not isinstance(mode, str) for mode in modes):
            raise InvalidSetting
        if any(type(value) is not bool for value in profiles.values()):
            raise InvalidSetting
        if profiles.get(":danger-full-access") or "danger-full-access" in (modes or []):
            observe("Sandbox and permission profile allowlists", "Full access permitted")
            emit("CDX-007", "high", "Managed policy allows full access", "Sandbox and permission profile allowlists",
                 "The local requirements explicitly allow a mode or profile without filesystem isolation.",
                 "Restrict the managed allowlists and verify the effective policy.")
        return
    if object_setting(config, "hooks"):
        observe("hooks", "Configured")
        emit("CDX-004", "review", "Lifecycle hooks configured", "hooks",
             "Codex can invoke configured handlers during a session.",
             "Compare hook handlers with the approved baseline and verify which hooks load.")
    permission_profiles = object_setting(config, "permissions")
    active_profile = setting(config, "default_permissions", (str,))
    if active_profile == ":danger-full-access":
        observe("default_permissions", ":danger-full-access")
        emit("CDX-008", "high", "Default permission profile disables isolation", "default_permissions",
             "This file selects the full-access permission profile.",
             "Select an isolated profile and enforce the permitted profiles through managed requirements.")
    elif active_profile in permission_profiles:
        observe("default_permissions", "Custom profile")
        emit("CDX-009", "review", "Custom default permission profile", "default_permissions",
             "This file selects a custom profile that can change filesystem and network access.",
             "Review the effective profile against approved paths and network access.")
    profiles = object_setting(config, "profiles")
    for prefix, layer, report in named_layers(config, profiles, "profiles", "profiles", emit):
        sandbox = setting(layer, "sandbox_mode", (str,))
        approval = setting(layer, "approval_policy", (str, dict))
        choice(observe, prefix + "sandbox_mode", sandbox,
               ("read-only", "workspace-write", "danger-full-access"))
        choice(observe, prefix + "approval_policy",
               "granular" if isinstance(approval, dict) else approval,
               ("untrusted", "on-failure", "on-request", "never", "granular"))
        if sandbox == "danger-full-access":
            report("CDX-001", "high", "Filesystem sandbox disabled", "sandbox_mode",
                 "This setting removes Codex's filesystem sandbox when active.",
                 "Use read-only or workspace-write where feasible, or apply an approved external sandbox.")
        if approval == "never":
            report("CDX-002", "high" if sandbox == "danger-full-access" else "review",
                 "Interactive approvals disabled", "approval_policy",
                 "When active, Codex does not prompt for approval. A restricted sandbox can still block actions.",
                 "Use on-request for interactive escalation or document the controls around unattended use.")
        workspace_write = object_setting(layer, "sandbox_workspace_write")
        roots = setting(workspace_write, "writable_roots", (list,)) or []
        if any(not isinstance(root, str) for root in roots):
            raise InvalidSetting
        if roots:
            report("CDX-005", "review", "Additional writable roots configured", "sandbox_workspace_write.writable_roots",
                   "The workspace sandbox can give the agent write access outside its normal workspace.",
                   "Review the effective writable roots against approved locations.")
        if setting(workspace_write, "network_access", (bool,)) is not None:
            observe(prefix + "sandbox_workspace_write.network_access",
                    "Enabled" if workspace_write["network_access"] else "Disabled")
        if workspace_write.get("network_access") is True:
            report("CDX-003", "medium", "Network enabled in workspace sandbox",
                 "sandbox_workspace_write.network_access",
                 "This setting allows network access when the workspace-write sandbox is active.",
                 "Disable network access where feasible or enforce an egress policy outside the harness.")
    mcp(config, "mcp_servers", emit, observe)
    if setting(object_setting(config, "otel"), "log_user_prompt", (bool,)) is True:
        emit("CDX-006", "review", "Prompt logging enabled", "otel.log_user_prompt",
             "Telemetry can include prompt text when an exporter is active.",
             "Verify the exporter and disable prompt text collection unless organizational policy allows it.")
    for index, (name, provider) in enumerate(object_setting(config, "model_providers").items(), 1):
        if not isinstance(provider, dict):
            raise InvalidSetting
        report = scoped(emit, f"model_providers entry {index} / ", ("model_providers", name))
        credentials(object_setting(provider, "http_headers"), "http_headers", report)


def claude(config, source, emit, observe):
    permissions = object_setting(config, "permissions")
    mode = setting(permissions, "defaultMode", (str,))
    choice(observe, "permissions.defaultMode", mode,
           ("default", "acceptEdits", "plan", "dontAsk", "bypassPermissions", "auto"))
    if mode == "bypassPermissions":
        project_setting = source.relative.as_posix() in (".claude/settings.json", ".claude/settings.local.json")
        emit("CLD-001", "review" if project_setting else "high", "Permission bypass requested",
             "permissions.defaultMode",
             "Current Claude Code releases ignore this mode in project and local settings. Review older deployments."
             if project_setting else "When effective, this mode bypasses normal permission prompts.",
             "Remove bypass mode and enforce an approved permission policy.")
    allow = items(permissions.get("allow"))
    for name in ("allow", "ask", "deny"):
        if name in permissions:
            entries = setting(permissions, name, (list,))
            if any(not isinstance(entry, str) for entry in entries):
                raise InvalidSetting
            if name != "allow":
                observe(f"permissions.{name}", f"{len(entries)} rule(s)")
    broad = {"Bash", "Bash(*)", "Edit", "Edit(*)", "Write", "Write(*)", "*"}
    categories = sorted({rule.strip().split("(")[0] for rule in allow if rule.strip() in broad})
    if "allow" in permissions:
        observe("permissions.allow", "Broad grant · " + ", ".join(categories) if categories else f"{len(allow)} rule(s)")
    if categories:
        emit("CLD-002", "high", "Broad shell or write permission", "permissions.allow",
             "An allow rule covers an entire tool or broad operation. Higher-priority rules can constrain it.",
             "Use narrowly scoped rules and confirm the merged permissions in Claude Code.")
    sandbox = object_setting(config, "sandbox")
    enabled = setting(sandbox, "enabled", (bool,))
    if isinstance(enabled, bool):
        observe("sandbox.enabled", "Enabled" if enabled else "Disabled")
    if enabled is False:
        emit("CLD-003", "medium", "Shell sandbox explicitly disabled", "sandbox.enabled",
             "This file requests that filesystem and network sandboxing for Bash be disabled.",
             "Enable sandboxing where supported and verify isolation under managed policy.")
    fail_closed = setting(sandbox, "failIfUnavailable", (bool,))
    allow_outside = setting(sandbox, "allowUnsandboxedCommands", (bool,))
    excluded = setting(sandbox, "excludedCommands", (list,)) or []
    if any(not isinstance(command, str) for command in excluded):
        raise InvalidSetting
    if enabled is True and (fail_closed is not True or allow_outside is not False):
        observe("sandbox", " · ".join(f"{key}={str(value).lower() if value is not None else 'unset'}"
                                     for key, value in (("failIfUnavailable", fail_closed),
                                                        ("allowUnsandboxedCommands", allow_outside))))
        emit("CLD-006", "medium", "Shell sandbox can fall back to unsandboxed execution", "sandbox",
             "This layer enables the sandbox without explicitly blocking startup fallback and unsandboxed retries.",
             "Verify the merged policy. Require sandbox availability and block unsandboxed retries where isolation is required.")
    if excluded:
        emit("CLD-007", "review", "Commands excluded from the shell sandbox", "sandbox.excludedCommands",
             "Configured exclusions can run outside Bash isolation when effective.",
             "Compare exclusions against the approved baseline and verify the merged sandbox policy.")
    if setting(config, "enableAllProjectMcpServers", (bool,)) is True:
        observe("enableAllProjectMcpServers", "Enabled")
        emit("CLD-004", "medium", "Project MCP servers are broadly approved", "enableAllProjectMcpServers",
             "This setting can approve all MCP servers in project configuration.",
             "Review and approve individual servers or use a managed allowlist.")
    if object_setting(config, "hooks"):
        observe("hooks", "Configured")
        emit("CLD-005", "review", "Lifecycle hooks configured", "hooks",
             "Hooks can act automatically at configured lifecycle events.",
             "Review hook handlers and their origins before trusting this configuration.")
    credentials(object_setting(config, "env"), "env", emit)
    mcp(config, "mcpServers", emit, observe)


def opencode(config, _source, emit, observe):
    _, v2_mcp = mcp_servers(config, "mcp", opencode=True)
    if v2_mcp or "permissions" in config or "agents" in config:
        outside = None
        for rule in setting(config, "permissions", (list,)) or []:
            if isinstance(rule, dict) and rule.get("action") in ("*", "external_directory") and rule.get("resource") == "*":
                outside = rule.get("effect")
        if outside is None:
            observe("permissions", "No blanket outside-directory rule")
            emit("OPC-004", "review", "No blanket outside-directory restriction in this file", "permissions",
                 "OpenCode V2 permits outside-directory access by default. This file has no blanket rule for that boundary.",
                 "Verify merged permissions, including agent overrides. Require approval or deny outside-directory access where policy calls for it.")
    agents = object_setting(config, "agents") or object_setting(config, "agent")
    for prefix, layer, report in named_layers(config, agents, "Agent", "agents", emit):
        legacy = setting(layer, "permission", (str, dict))
        for value in mapping(legacy).values():
            if not isinstance(value, (str, dict)) or any(not isinstance(v, str) for v in mapping(value).values()):
                raise InvalidSetting
        permissions = setting(layer, "permissions", (list,)) or []
        if legacy is not None:
            observe(prefix + "permission", "Legacy rules configured")
        if "permissions" in layer:
            observe(prefix + "permissions", f"{len(permissions)} rule(s)")
        for index, rule in enumerate(permissions, 1):
            if not isinstance(rule, dict):
                raise InvalidSetting
            effect = setting(rule, "effect", (str,))
            resource = setting(rule, "resource", (str,))
            action = setting(rule, "action", (str,))
            if None in (effect, resource, action):
                raise InvalidSetting
            if (effect == "allow" and resource == "*"
                    and action in ("*", "shell", "edit", "external_directory", "execute")):
                observe(prefix + f"permissions entry {index}", f"allow {action} · all resources (*)")
                report("OPC-001", "high", "Broad tool permission", f"permissions entry {index}",
                     "This rule allows a sensitive tool across all resources. Later rules and policies can constrain it.",
                     "Replace blanket allows with scoped rules and verify the effective policy.", ("permissions", action))
        sensitive = [mapping(legacy).get(name) for name in ("*", "bash", "edit", "external_directory")]
        if legacy == "allow" or any(rule == "allow" or mapping(rule).get("*") == "allow" for rule in sensitive):
            report("OPC-002", "high", "Broad legacy tool permission", "permission",
                 "Legacy permissions allow a sensitive tool broadly where the V1 format is supported.",
                 "Use scoped approvals and verify how the installed OpenCode version interprets the rules.")
    if config.get("plugins") or config.get("plugin"):
        observe("plugins / plugin", "Configured")
        emit("OPC-003", "review", "Plugins configured", "plugins / plugin",
             "The harness can load configured plugin code.",
             "Review plugin origins and use a managed allowlist for approved plugins.")
    providers = object_setting(config, "providers") or object_setting(config, "provider")
    for index, (name, provider) in enumerate(providers.items(), 1):
        if not isinstance(provider, dict):
            raise InvalidSetting
        report = scoped(emit, f"Provider entry {index} / ", ("providers", name))
        credentials(object_setting(provider, "options"), "options", report)
        credentials(object_setting(provider, "settings"), "settings", report)
        credentials(object_setting(provider, "headers"), "headers", report)
    mcp(config, "mcp", emit, observe, opencode=True)


def pi(config, source, emit, observe):
    if source.relative.name == "trust.json":
        if any(value is not None and type(value) is not bool for value in config.values()):
            raise InvalidSetting
        count = sum(value is True for value in config.values())
        observe("Saved project trust approvals", count)
        if count:
            emit("PI-006", "review", "Saved project trust approvals", "Saved project trust approvals",
                 "Previously approved project paths can load protected project resources without a new prompt.",
                 "Review saved decisions locally, including inherited approvals for parent directories.")
        return
    if source.relative.name == "mcp.json":
        mcp(config, "mcpServers", emit, observe, pi_commands=True)
        return
    if source.relative.name == "models.json":
        for index, (name, provider) in enumerate(object_setting(config, "providers").items(), 1):
            if not isinstance(provider, dict):
                raise InvalidSetting
            report = scoped(emit, f"Provider entry {index} / ", ("providers", name))
            credentials(provider, "provider settings", report)
            credentials(object_setting(provider, "headers"), "headers", report)
        return
    if setting(config, "sessionDir", (str,)):
        emit("PI-007", "review", "Custom Pi session storage configured", "sessionDir",
             "Pi can write session data to a custom path, including a path supplied by a project.",
             "Verify who can access the destination and how retention is enforced.")

    if source.scope == "User":
        trust = setting(config, "defaultProjectTrust", (str,))
        choice(observe, "defaultProjectTrust", trust, ("ask", "always", "never"))
        if trust == "always":
            emit("PI-001", "high", "Projects trusted by default", "defaultProjectTrust",
                 "When no higher-priority trust decision applies, Pi can load project settings, packages, and extensions without asking.",
                 "Set the default to ask or never and review saved project trust decisions separately.")

    packages = setting(config, "packages", (list,)) or []
    for package in packages:
        specification = package.get("source") if isinstance(package, dict) else package
        if not isinstance(specification, str) or not specification.strip():
            raise InvalidSetting
    if packages:
        observe("packages", f"{len(packages)} declaration(s)")
        emit("PI-002", "review", "Pi packages configured", "packages",
             "Configured packages can load extensions or other resources when active.",
             "Review package origins and enabled resources. Pin approved remote packages to a reviewed release or commit.")

    extensions = setting(config, "extensions", (list,)) or []
    if any(not isinstance(entry, str) or not entry.strip() for entry in extensions):
        raise InvalidSetting
    if any(not entry.strip().startswith(("-", "!", "builtin:", "+builtin:")) for entry in extensions):
        observe("extensions", "External extension paths configured")
        emit("PI-003", "review", "External extension paths configured", "extensions",
             "Pi can execute extensions declared by these paths with the access of the running process.",
             "Review the extension source and approve only the extensions this workflow needs.")

    for key in ("shellPath", "shellCommandPrefix"):
        value = setting(config, key, (str,))
        if value and value.strip():
            observe(key, "Configured")
            emit("PI-004", "review", "Shell execution override configured", key,
                 "This setting changes the shell executable or how Pi invokes shell commands.",
                 "Review the configured value locally and keep approved shell wrappers under change control.")


BUILTINS = {"Codex": codex, "Claude Code": claude, "OpenCode": opencode, "Pi": pi}


def destination_host(value):
    try:
        endpoint = urlsplit(value)
        if endpoint.scheme in ("http", "https"):
            return (endpoint.hostname or "").lower().rstrip(".")
    except ValueError:
        pass
    return ""


def destination_checks(config, source, allowed, emit):
    def check(value, kind, field, subject):
        if value and destination_host(value) not in allowed:
            emit("DST-001", "high", f"{kind} destination outside the allowlist", field,
                 "The configured endpoint could not be matched to an approved host.",
                 "Verify the destination locally and move the integration to an approved endpoint.", subject)

    harness = source.harness
    mcp_key = {"Codex": "mcp_servers", "Claude Code": "mcpServers", "OpenCode": "mcp", "Pi": "mcpServers"}[harness]
    if harness != "Pi" or source.relative.name == "mcp.json":
        servers, v2 = mcp_servers(config, mcp_key, opencode=harness == "OpenCode")
        for index, (name, server) in enumerate(servers.items(), 1):
            if not isinstance(server, dict):
                raise InvalidSetting
            enabled = server.get("disabled") is not True if v2 else server.get("enabled") is not False
            if enabled:
                check(setting(server, "url", (str,)), "MCP", f"MCP entry {index}", ("mcp", name))
    if harness == "Codex" and source.relative.suffix == ".toml" and source.relative.name != "requirements.toml":
        check(setting(config, "openai_base_url", (str,)), "Model provider", "openai_base_url", ("provider", "openai_base_url"))
        for index, (name, provider) in enumerate(object_setting(config, "model_providers").items(), 1):
            check(setting(provider, "base_url", (str,)), "Model provider", f"Provider entry {index}", ("provider", name))
        otel = object_setting(config, "otel")
        for key in ("exporter", "trace_exporter", "metrics_exporter"):
            for transport, options in mapping(otel.get(key)).items():
                if transport in ("otlp-http", "otlp-grpc") and isinstance(options, dict):
                    check(setting(options, "endpoint", (str,)), "Telemetry", f"otel.{key}", ("telemetry", key, transport))
    if harness == "OpenCode" or (harness == "Pi" and source.relative.name == "models.json"):
        providers = object_setting(config, "providers") or object_setting(config, "provider")
        for index, (name, provider) in enumerate(providers.items(), 1):
            if not isinstance(provider, dict):
                raise InvalidSetting
            if harness == "OpenCode":
                for section in ("options", "settings"):
                    options = object_setting(provider, section)
                    check(setting(options, "baseURL", (str,)), "Model provider", f"Provider entry {index} / {section}",
                          ("provider", name, section))
            else:
                check(setting(provider, "baseUrl", (str,)), "Model provider", f"Provider entry {index}", ("provider", name))
    if harness == "Claude Code":
        env = object_setting(config, "env")
        for key in ("ANTHROPIC_BASE_URL", "OTEL_EXPORTER_OTLP_ENDPOINT", "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
                    "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT"):
            kind = "Model provider" if key == "ANTHROPIC_BASE_URL" else "Telemetry"
            check(setting(env, key, (str,)), kind, key, ("env", key))


def package_checks(config, source, allowed, emit):
    if source.harness == "Pi" and source.relative.name not in ("mcp.json", "models.json", "trust.json"):
        packages = ((item, "source") for item in setting(config, "packages", (list,)) or [])
    elif source.harness == "OpenCode":
        packages = ((item, "package") for key in ("plugins", "plugin")
                    for item in setting(config, key, (list,)) or [])
    else:
        return
    for index, (item, key) in enumerate(packages, 1):
        reference = item if isinstance(item, str) else mapping(item).get(key)
        if not isinstance(reference, str) or not reference.strip():
            raise InvalidSetting
        if reference not in allowed:
            emit("PKG-001", "high", "Configured package outside the allowlist", f"Package entry {index}",
                 "The declared package reference does not exactly match an approved reference.",
                 "Review the package source and pin it to an approved release before loading it.", ("package", reference))


def custom_rule(config, emit, observe, rule):
    value = config
    for segment in rule["path"]:
        if not isinstance(value, dict):
            raise InvalidSetting
        if segment not in value:
            return
        value = value[segment]
    path = ".".join(rule["path"])
    matched = "equals" not in rule or (
        type(value) is type(rule["equals"]) and value == rule["equals"]
    )
    observe(path, "Matched rule" if matched else "Present")
    if matched:
        emit(rule["id"], rule["severity"], rule["title"], path, rule["why"], rule["fix"])


def read_rule_pack(path):
    from functools import partial

    try:
        spec = json.loads(path.read_text(encoding="utf-8"))
        harness = spec["harness"]
        rules = spec["rules"]
        if not isinstance(harness, str) or not harness.strip() or not isinstance(rules, list) or not rules:
            raise ValueError
        for rule in rules:
            for field in ("id", "title", "why", "fix"):
                if not isinstance(rule[field], str) or not rule[field].strip():
                    raise ValueError
            if (rule["severity"] not in SEVERITY or not isinstance(rule["path"], list) or not rule["path"]
                    or any(not isinstance(segment, str) or not segment for segment in rule["path"])):
                raise ValueError
            if "equals" in rule and type(rule["equals"]) not in (str, int, float, bool, type(None)):
                raise ValueError
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError("Invalid rule pack. See examples/rules.json for the required fields.") from error
    return harness, [partial(custom_rule, rule=rule) for rule in rules]
