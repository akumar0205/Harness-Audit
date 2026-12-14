"use strict";
// Both fleet front ends and the offline report render the same investigation.
function investigationPanel(detail) {
  const {item:f, play, context:c, related, history, link, navigate} = detail;
  const make = (tag, text, cls) => {
    const el = document.createElement(tag);
    if (text !== undefined) el.textContent = text;
    if (cls) el.className = cls;
    return el;
  };
  const date = t => t ? new Date(t * 1000).toLocaleString() : "Unknown";
  const box = make("div", undefined, "investigation");
  const heading = title => box.append(make("h4",title));
  const observed = f.controls.map(x => x.value).join(" · ") || "Value unavailable · " + f.title;
  const target = c.target || play.target || "Consult the approved configuration";
  const baseline = c.target ? "Assigned target" : "Suggested target";
  const runtime = ({confirmed_active:"Confirmed active",confirmed_inactive:"Confirmed inactive"})[f.effective_status] || "Unverified";
  const owner = f.case?.owner || c.owner || "Unassigned";
  const activity = c.activity ? ({process_seen:"Process observed",activity_under_review:"Activity under review",
    no_match:"No matching activity reported"})[c.activity.signal] + " · " + c.activity.reference +
    " · " + date(c.activity.observed) : "No linked telemetry";
  const controls = c.control || "CIS Control 4 · Secure configuration (reference only)";
  const verify = play.verify || "Confirm the active setting against the applicable policy.";
  const closure = "Rescan the same source under the assigned policy. Require complete coverage, confirm the effective setting and attach the review reference.";
  const rollback = "If the workflow breaks, restore the last approved configuration and recheck permissions with the owner.";
  const combined = new Set([f.rule,...related.map(x=>x.rule)]);
  const paired = combined.has("CDX-001") && combined.has("CDX-002") && !f.resolved_at && !f.superseded_at;
  const regressed = history.some(x=>x.transition === "reopened");
  const factors = [];
  if (paired) factors.push("Broad filesystem access and disabled prompts appear in this source. Check the active profile.");
  if (regressed) factors.push("This finding reopened after closure.");
  if (["high","critical"].includes(c.criticality?.toLowerCase())) factors.push("Inventory marks this asset as sensitive.");
  if (c.activity?.signal === "activity_under_review") factors.push("The security team linked activity for review.");
  if (f.case?.overdue) factors.push("The case deadline has passed.");
  const priority = f.resolved_at || f.superseded_at ? "Historical" :
    detail.degraded ? "Verify coverage" : f.case?.overdue ? "Overdue" :
    f.effective_status === "confirmed_inactive" ? "Monitor" :
    f.case?.state === "accepted_risk" ? "Accepted risk" :
    f.severity === "high" && factors.length ? "Priority review" : f.severity === "high" ? "High priority" : "Review";
  const reason = factors.join(" ") || "Check effective permissions before escalation.";
  const confidence = detail.degraded ? "Coverage incomplete" :
    runtime === "Unverified" ? "File observation only" : "Analyst verified";
  const exposure = c.criticality ? c.criticality + " asset criticality" : "Asset criticality unknown";
  const priorityLine = make("div",undefined,"risk-line");
  priorityLine.append(make("b",priority),make("span","Runtime · " + runtime),make("span",f.rule));
  box.append(priorityLine, make("p",reason));
  if (detail.degraded) box.append(make("p","Coverage is stale or incomplete. Revalidate previous decisions."));
  const comparison = make("div",undefined,"evidence-diff");
  for (const [label,value] of [["Observed",observed],[baseline,target]]) {
    const block = make("div");
    block.append(make("span",label),make("code",value));
    comparison.append(block);
  }
  box.append(make("code",f.file+" · "+f.field,"setting-name"),comparison);
  const info = make("dl",undefined,"asset-grid");
  const fields = [
    ["Device",c.asset || f.endpoint],["Account",c.account],["Repository",c.repository],
    ["Owner",owner],["Team",c.group],["Environment",c.environment],["Criticality",c.criticality],
    ["Harness",[f.harness,c.version].filter(Boolean).join(" ")],["Scope",f.scope],["Activity",activity]
  ];
  for (const [label,value] of fields) {
    const cell = make("div");
    cell.append(make("dt",label),make("dd",value || "Unknown"));
    info.append(cell);
  }
  box.append(info);
  box.append(make("p", "Confidence · " + confidence + " / Exposure · " + exposure));
  if (f.case) box.append(make("p",[f.case.ticket,f.case.state.replaceAll("_"," "),"Due " + date(f.case.due)].join(" · ")));
  if (c.activity) box.append(make("p","Linked telemetry expires " + date(c.activity.expires) + ". A process observation does not establish use of this permission."));
  if (related.length) {
    heading("Related findings in this source");
    const group = make("div",undefined,"peer-links");
    for (const peer of related) {
      const button = make("button",peer.rule + " · " + peer.title);
      button.type = "button";
      button.onclick = () => navigate(peer.key);
      group.append(button);
    }
    box.append(group);
  }
  heading("Remediation playbook");
  box.append(make("p",f.why));
  const steps = make("ol");
  for (const text of [f.fix,verify,closure]) steps.append(make("li",text));
  box.append(steps);
  const more = make("details");
  more.append(make("summary","Impact, rollback and policy"),
    make("p",play.impact || "Test the change with the affected team."),
    make("p",rollback),make("p",controls));
  box.append(more);
  if (detail.exposure) {
    heading("Fleet exposure · " + f.rule);
    box.append(make("p",detail.exposure));
    if (detail.counts) {
      const totals = make("dl",undefined,"asset-grid");
      for (const [label,value] of Object.entries(detail.counts)) {
        const cell=make("div");
        cell.append(make("dt",label),make("dd",value));
        totals.append(cell);
      }
      box.append(totals);
    }
  }
  if (history.length) {
    heading("Change history");
    const track = make("ol",undefined,"change-track");
    for (const entry of history) {
      const row = make("li");
      row.append(make("time",date(entry.at)), make("strong",entry.transition.replaceAll("_"," ")),
        make("code",["resolved","superseded"].includes(entry.transition) ? "Prior observation closed" :
          entry.values.join(", ") || "No value recorded"));
      track.append(row);
    }
    box.append(track);
  }
  const resources = make("div",undefined,"peer-links");
  const refs = {
    "Codex":["codex-permissions","https://developers.openai.com/codex/permissions"],
    "Claude Code":["claude-code-sandbox","https://code.claude.com/docs/en/permissions"],
    "Pi":["pi-project-trust","https://github.com/earendil-works/pi/tree/main/packages/coding-agent"],
    "OpenCode":[null,"https://opencode.ai/docs/permissions/"]
  };
  const reference = (text,url) => {
    if (!url) return;
    const a = make("a",text);
    a.href = url;
    a.rel = "noreferrer noopener";
    a.target = "_blank";
    resources.append(a);
  };
  const [guide,docs] = Object.hasOwn(refs,f.harness) ? refs[f.harness] : [];
  reference("Harness documentation",docs);
  if (guide) reference("SOC rollout guide","https://harness-audit.dev/guides/"+guide);
  if (f.rule.startsWith("MCP-")) reference("MCP transports","https://modelcontextprotocol.io/specification/latest/basic/transports");
  if (!c.control) reference("CIS Control 4","https://www.cisecurity.org/controls/secure-configuration-of-enterprise-assets-and-software");
  box.append(resources);
  const ticket = [
    (detail.synthetic ? "[SYNTHETIC] " : "") + "["+f.rule+"] "+f.title,
    priority+" · Severity "+f.severity+" · Runtime "+runtime,reason,
    ...fields.map(([k,v])=>k+" · "+(v || "Unknown")),
    "Location · "+f.file+" · "+f.field, "Observed · "+observed,baseline+" · "+target,
    "Policy · "+controls,"Impact · "+f.why,"Remediation · "+f.fix,"Validation · "+verify,closure,rollback,
    "Confidence · "+confidence+" / Exposure · "+exposure,
    "Related · "+(related.map(x=>x.rule).join(", ") || "None"),
    "Case · "+(f.case ? [f.case.ticket,f.case.state,date(f.case.due)].join(" · ") : "No case or deadline recorded"),
    "Finding · "+link
  ].join("\n");
  const tools = make("div",undefined,"action-bar"), status = make("span");
  status.setAttribute("role","status");
  const preview = make("textarea");
  preview.readOnly = true;
  preview.rows = 10;
  preview.hidden = true;
  preview.setAttribute("aria-label","Text to copy");
  const button = (text,handler) => {
    const b = make("button",text); b.type="button"; b.onclick=handler; tools.append(b);
  };
  async function copy(value) {
    try {
      await navigator.clipboard.writeText(value);
      status.textContent="Copied";
    } catch {
      preview.value=value; preview.hidden=false; preview.select();
      status.textContent="Select and copy the text below";
    }
  }
  button("Generate ticket",()=>{
    preview.hidden = !preview.hidden && preview.value === ticket;
    preview.value=ticket;
    status.textContent="";
  });
  button("Copy ticket",()=>copy(ticket));
  button("Copy fix",()=>copy(f.fix+"\n"+verify));
  if (link.startsWith("https://") || link.startsWith("http://")) button("Copy link",()=>copy(link));
  box.append(tools,status,preview);
  return box;
}
