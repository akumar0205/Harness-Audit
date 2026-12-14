"use strict";

const byId = (id) => document.getElementById(id);
let data;
let page = 1;
let requestVersion = 0;
let searchTimer;

function node(tag, text, className) {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = text;
  if (className) element.className = className;
  return element;
}

function when(epoch) {
  return epoch ? new Date(epoch * 1000).toLocaleString() : "Never";
}

async function api(path, payload, {download = false} = {}) {
  const options = payload === undefined ? {} : {
    method: "POST", headers: {"Content-Type": "application/json", "X-Audit-Action": "1"},
    body: JSON.stringify(payload)
  };
  const response = await fetch("/api/v1/" + path, options);
  if (response.redirected || !response.headers.get("content-type")?.includes("application/json")) {
    throw new Error("Reload the page to sign in again.");
  }
  if (download && response.ok) return response.blob();
  const value = await response.json();
  if (!response.ok) throw new Error(value.error || "Request failed");
  return value;
}

function renderMetrics() {
  const values = [
    ["Open high findings", data.open_high, () => {
      showView("findings");
      byId("search").value = "";
      byId("severity").value = "high";
      byId("finding-state").value = "open";
      resetFilters();
    }],
    ["Active collectors", data.endpoints.filter((item) => !item.revoked_at).length],
    ["Stale collectors", data.endpoints.filter((item) => item.stale).length],
    ["Incomplete scans", data.endpoints.filter((item) => !item.revoked_at &&
      ["partial", "failed", "empty", "unverified"].includes(item.scan_status)).length]
  ];
  byId("metrics").replaceChildren(...values.map(([label, count, action]) => {
    const group = node("div");
    const term = node("dt");
    if (action) {
      const button = node("button", label, "metric-link");
      button.type = "button";
      button.addEventListener("click", action);
      term.append(button);
    } else {
      term.textContent = label;
    }
    group.append(term, node("dd", count));
    return group;
  }));
}

function renderFindings() {
  if (!data) return;
  const findings = data.findings;
  const first = (data.page - 1) * data.page_size;
  const last = first + findings.length;
  byId("count").textContent = findings.length ? (first + 1) + "–" + last + " of " + data.total + " findings"
    : data.total ? "This page is empty." : "No matching findings.";
  byId("finding-pages").hidden = data.page === 1 && last >= data.total;
  byId("previous-page").disabled = data.page === 1;
  byId("next-page").disabled = last >= data.total;
  byId("finding-list").replaceChildren(...findings.map(item=>findingRow(item)));
}

function findingRow(item, detail) {
    const row = node("details");
    const summary = node("summary");
    summary.append(node("span", item.severity, "severity " + item.severity), node("strong", item.title),
      node("small", [item.endpoint, item.harness, item.file].join(" · ")));
    if (item.case) summary.append(node("small", [item.case.owner, item.case.ticket,
      item.case.overdue ? "Overdue" : item.case.state.replaceAll("_", " ")].join(" · ")));
    const evidence = node("div", undefined, "evidence");
    const panel = node("div");
    evidence.append(panel);
    row.addEventListener("toggle", async () => {
      if (!row.open || panel.dataset.loaded) return;
      panel.textContent="Loading investigation…";
      try {
        const result = detail || await api("investigations/" + item.endpoint_id + "/" + item.key);
        if (item.evidence_id !== result.item.evidence_id) throw new Error("Evidence changed. Refresh to review.");
        const index = new Map(data.endpoints.map(e=>[e.id,e]));
        const endpoint = index.get(item.endpoint_id);
        const teams = new Map();
        for (const id of result.affected) {
          const group = index.get(id)?.assignment?.group || "Unassigned";
          teams.set(group,(teams.get(group)||0)+1);
        }
        const exposure = result.affected.length + " active collectors with open observations. " +
          Array.from(teams, ([name,count])=>name+" · "+count).join(" / ");
        const context = {owner:endpoint?.assignment?.owner,group:endpoint?.assignment?.group,...result.context};
        const link = location.origin + "/#finding/" + item.endpoint_id + "/" + item.key;
        panel.replaceChildren(investigationPanel({...result,context,exposure,link,
          degraded:!endpoint || endpoint.stale || endpoint.scan_status!=="complete",
          navigate:key=>{ location.hash="finding/" + item.endpoint_id + "/" + key; }}));
        panel.dataset.loaded="true";
      } catch (error) { panel.textContent=error.message; }
    });
    if (item.review) evidence.append(node("p", item.review.note + " · " + item.review.by + " · " + when(item.review.at)));
    if (item.review) evidence.append(node("p", "Review expires " + when(item.review.at + 604800)));
    if (data.analyst && item.can_review) evidence.append(reviewForm(item));
    if (item.case) {
      const c = item.case;
      evidence.append(node("p", [c.state.replaceAll("_", " "), c.owner, c.ticket, c.reason,
        (c.overdue ? "Overdue since " : "Due ") + when(c.due), c.actor].join(" · ")));
    }
    if (data.analyst && !item.resolved_at && !item.superseded_at) evidence.append(caseForm(item));
    const history = ["First seen " + when(item.first_seen), "Last seen " + when(item.last_seen)];
    if (item.resolved_at) history.push("Resolved " + when(item.resolved_at));
    if (item.superseded_at) history.push("Superseded by a collector upgrade " + when(item.superseded_at));
    evidence.append(node("p", history.join(" · ")));
    row.append(summary, evidence);
    return row;
}

async function followFinding() {
  const panel = byId("linked-finding");
  panel.replaceChildren();
  const match = location.hash.match(/^#finding\/([a-f0-9-]{36})\/([a-f0-9]{64})$/);
  if (!data || !match) return;
  showView("findings");
  try {
    const detail = await api("investigations/" + match[1] + "/" + match[2]);
    if (match[0] !== location.hash) return;
    const row = findingRow(detail.item,detail);
    const close = node("button","Clear linked finding");
    close.onclick = () => {location.hash="";};
    panel.replaceChildren(close,row);
    row.open = true;
    panel.scrollIntoView();
  } catch (error) {panel.textContent=error.message;}
}
window.addEventListener("hashchange",followFinding);

function caseForm(item) {
  const form = node("form"), state = node("select"), feedback = node("p");
  state.setAttribute("aria-label", "Case status");
  const states = ["investigating", "assigned", "pending_verification"];
  if (data.engineer && item.can_review) states.push("accepted_risk");
  for (const value of states) {
    const option = node("option", value.replaceAll("_", " "));
    option.value = value;
    option.selected = item.case?.state === value;
    state.append(option);
  }
  form.append(node("strong", "Remediation"), state);
  const inputs = {};
  for (const [key, label] of Object.entries({owner:"Owner", ticket:"Ticket", reason:"Reason or evidence reference", due:"Deadline (local time)"})) {
    const input = node("input");
    inputs[key] = input;
    input.required = true;
    input.maxLength = key === "reason" ? 300 : 100;
    input.placeholder = label;
    input.setAttribute("aria-label", label);
    if (key === "due") {
      input.type = "datetime-local";
      if (item.case) {
        const date = new Date(item.case.due * 1000);
        input.value = new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0,16);
      }
    } else input.value = item.case?.[key] || "";
    form.append(input);
  }
  feedback.setAttribute("role", "status");
  form.append(node("button","Save case"), feedback);
  form.addEventListener("submit", async event => {
    event.preventDefault();
    try {
      await api("admin/case", {endpoint_id:item.endpoint_id, finding_key:item.key, evidence_id:item.evidence_id,
        state:state.value, owner:inputs.owner.value.trim(), ticket:inputs.ticket.value.trim(),
        reason:inputs.reason.value.trim(), due:Math.floor(Date.parse(inputs.due.value)/1000)});
      await refresh();
      byId("status").textContent = "Case saved.";
    } catch (error) { feedback.textContent = error.message; }
  });
  return form;
}

function reviewForm(item) {
  const form = node("form");
  const verdict = node("select");
  verdict.setAttribute("aria-label", "Effective setting verdict");
  for (const [value, label] of [["confirmed_active", "Confirmed active"], ["confirmed_inactive", "Confirmed inactive"]]) {
    const option = node("option", label);
    option.value = value;
    verdict.append(option);
  }
  const note = node("input");
  note.placeholder = "Verification reference";
  note.setAttribute("aria-label", "Verification reference");
  note.maxLength = 300;
  note.required = true;
  const save = node("button", "Record verification");
  const feedback = node("p");
  feedback.setAttribute("role", "status");
  form.append(node("p", "Verify the setting in the harness or include a ticket reference. Avoid pasting secrets."),
    verdict, note, save, feedback);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    try {
      await api("admin/review", {endpoint_id: item.endpoint_id, finding_key: item.key,
        evidence_id: item.evidence_id, verdict: verdict.value, note: note.value.trim()});
      await refresh();
      byId("status").textContent = "Verification recorded.";
    } catch (error) {
      feedback.textContent = error.message;
    }
  });
  return form;
}

function renderEndpoints() {
  byId("enrollment").hidden = !data.admin;
  byId("endpoint-empty").hidden = Boolean(data.endpoints.length);
  byId("endpoint-list").replaceChildren(...data.endpoints.map((item) => {
    const row = node("tr");
    const state = item.revoked_at ? "Revoked" : [
      item.stale ? "Stale" : "", item.scan_status || "Awaiting first scan",
      "Policy " + item.policy_state, item.assignment?.group, item.assignment?.owner,
      item.sequence_gap ? item.sequence_gap + " missing reports" : "",
      item.discovery ? item.discovery.roots + " roots, " + item.discovery.discovered + " nested, " +
        item.discovery.excluded + " excluded, " + item.discovery.inaccessible + " inaccessible" +
        (item.discovery.truncated ? ", truncated" : "") : ""
    ].filter(Boolean).join(" · ");
    row.append(node("td", item.label), node("td", state), node("td", when(item.last_success)),
      node("td", when(item.last_received)),
      node("td", item.expected_count == null ? "Unverified" : item.coverage + " / " + item.expected_count));
    const action = node("td");
    if (item.observed_policy) {
      const details = node("details");
      details.append(node("summary","Scan policy"), node("p","Collector " + item.collector_version),
        node("code",item.observed_policy), node("p","Expected " + (item.assignment?.policy || "unassigned")));
      action.append(details);
    }
    const inspect = node("button", "View sources");
    inspect.type = "button";
    inspect.setAttribute("aria-label", "View sources for " + item.label);
    inspect.addEventListener("click", () => showInventory(item.id));
    action.append(inspect);
    if (data.admin && !item.revoked_at) {
      const rotate = node("button", "Rotate credential");
      rotate.type = "button";
      rotate.addEventListener("click", async () => {
        try {
          const issued = await api("admin/rotation", {endpoint_id: item.id});
          showToken(issued.token, "Run collector.py rotate on " + item.label +
            " and enter this grant. It expires in 15 minutes.");
        } catch (error) {
          byId("status").textContent = error.message;
        }
      });
      rotate.hidden = Boolean(item.managed);
      action.append(rotate);
      const button = node("button", "Revoke");
      button.type = "button";
      button.setAttribute("aria-label", "Revoke " + item.label);
      button.addEventListener("click", async () => {
        if (!window.confirm("Revoke this collector’s access?")) return;
        try {
          await api("admin/revoke", {endpoint_id: item.id});
          await refresh();
        } catch (error) {
          byId("status").textContent = error.message;
        }
      });
      action.append(button);
    }
    row.append(action);
    return row;
  }));
}

async function showInventory(id) {
  const panel = byId("inventory");
  panel.replaceChildren(node("p", "Loading observed sources…"));
  try {
    const result = await api("collectors/" + id);
    panel.replaceChildren(node("h2", result.label + " sources"));
    panel.append(node("p", "Sampled · " + when(result.last_sampled) + " · Uploaded · " + when(result.last_received)));
    if (!result.sources.length) panel.append(node("p", "No sources in the latest report."));
    for (const source of result.sources) {
      const row = node("details");
      row.append(node("summary", [source.harness, source.file, source.status].join(" · ")));
      const controls = node("div", undefined, "evidence");
      controls.append(node("p", source.scope));
      for (const setting of source.controls) {
        const line = node("p");
        line.append(node("code", setting.field), document.createTextNode(" · " + setting.value));
        controls.append(line);
      }
      if (data.admin && source.status === "Not observed") {
        const retire = node("button", "Retire expected source");
        retire.type = "button";
        retire.addEventListener("click", async () => {
          if (!window.confirm("Remove this source from the collector’s expected coverage?")) return;
          try {
            await api("admin/retire-source", {endpoint_id: id, source_key: source.key});
            await refresh();
            await showInventory(id);
          } catch (error) {
            byId("status").textContent = error.message;
          }
        });
        controls.append(retire);
      }
      row.append(controls);
      panel.append(row);
    }
  } catch (error) {
    panel.replaceChildren(node("p", error.message));
  }
}

let activityVersion = 0;
async function renderActivity() {
  const version = ++activityVersion;
  const panel = byId("activity");
  panel.replaceChildren(node("p", "Loading alerts and changes…"));
  try {
    const [snapshot, bounds] = await Promise.all([api("alerts"), api("finding-events?limit=1")]);
    const timeline = await api("finding-events?limit=50&after=" + Math.max(0, bounds.latest_cursor - 50));
    if (version !== activityVersion) return;
    const groups = new Map(), endpoints = new Map();
    for (const e of data.endpoints) {
      if (e.revoked_at) continue;
      const name = e.assignment?.group || "Unassigned";
      if (!groups.has(name)) groups.set(name, {total:0, complete:0, high:0, overdue:0});
      const team = groups.get(name);
      endpoints.set(e.id, team);
      team.total++;
      if (!e.stale && e.scan_status === "complete") team.complete++;
    }
    const alerts = snapshot.alerts.map(alert => {
      const team = endpoints.get(alert.endpoint_id);
      if (team && alert.type === "high_finding") team.high++;
      if (team && alert.type === "overdue_finding") team.overdue++;
      const row = node("details");
      row.append(node("summary", [alert.label, alert.type.replaceAll("_"," "), alert.rule, alert.ticket].filter(Boolean).join(" · ")),
        node("p", [alert.owner, alert.effective_status, alert.status, alert.policy_state].filter(Boolean).join(" · ")),
        node("code",alert.id));
      if (alert.link) {
        const open = node("a","Open investigation");
        open.href = alert.link;
        row.append(node("p"));
        row.lastChild.append(open);
      }
      return row;
    });
    const table = node("table"), wrapper = node("div",undefined,"table-wrap");
    const heading = node("tr");
    for (const name of ["Group","Fresh and complete","High alerts","Overdue"]) heading.append(node("th",name));
    table.append(heading);
    for (const [name, team] of groups) {
      const row = node("tr");
      for (const cell of [name,team.complete + " / " + team.total,team.high,team.overdue]) row.append(node("td",cell));
      table.append(row);
    }
    wrapper.append(table);
    const changes = timeline.events.reverse().map(event => {
      const row = node("details");
      row.append(node("summary",[when(event.sampled_at),event.label,event.transition.replaceAll("_"," "),event.evidence.rule].join(" · ")),
        node("p", event.evidence.title),node("code",event.finding_key));
      const open = node("a","Open investigation");
      open.href = "#finding/" + event.endpoint_id + "/" + event.finding_key;
      row.append(node("p"));
      row.lastChild.append(open);
      return row;
    });
    panel.replaceChildren(wrapper, node("h3","Active alerts · " + alerts.length), ...alerts,
      node("h3","Latest finding changes"), ...(changes.length ? changes : [node("p","No recent events.")]));
  } catch (error) {
    if (version === activityVersion) panel.replaceChildren(node("p",error.message));
  }
}

async function refresh() {
  const version = ++requestVersion;
  byId("status").textContent = "Loading fleet data…";
  try {
    const params = new URLSearchParams({q: byId("search").value, severity: byId("severity").value,
      state: byId("finding-state").value, page});
    const overview = await api("overview?" + params);
    if (version !== requestVersion) return;
    data = overview;
    byId("export").hidden = !data.admin;
    byId("mode").textContent = data.demo ? "Local demo" : "";
    renderMetrics();
    renderFindings();
    renderEndpoints();
    followFinding();
    if (!byId("operations").hidden) renderActivity();
    byId("status").textContent = "";
  } catch (error) {
    if (version === requestVersion) byId("status").textContent = error.message;
  }
}

function showView(section) {
  if (section === "operations" && data) renderActivity();
  for (const item of ["findings", "endpoints", "operations"]) {
    byId(item).hidden = item !== section;
    byId(item + "-tab").setAttribute("aria-pressed", String(item === section));
  }
}

for (const section of ["findings", "endpoints", "operations"]) {
  byId(section + "-tab").addEventListener("click", () => showView(section));
}
function resetFilters() {
  page = 1;
  refresh();
}
byId("search").addEventListener("input", () => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(resetFilters, 200);
});
byId("severity").addEventListener("change", resetFilters);
byId("finding-state").addEventListener("change", resetFilters);
byId("previous-page").addEventListener("click", () => {
  if (page > 1) {
    page--;
    refresh();
  }
});
byId("next-page").addEventListener("click", () => {
  page++;
  refresh();
});
byId("refresh").addEventListener("click", refresh);
byId("export").addEventListener("click", async () => {
  try {
    const report = await api("admin/export", {}, {download: true});
    const url = URL.createObjectURL(report);
    const link = node("a");
    link.href = url;
    link.download = "harness-audit-fleet.json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (error) {
    byId("status").textContent = error.message;
  }
});
function showToken(token, instructions) {
  byId("issued").hidden = false;
  byId("issued-instruction").textContent = instructions;
  byId("token").value = token;
  byId("token").focus();
  byId("token").select();
}
byId("enrollment").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    const issued = await api("admin/enrollments", {label: byId("label").value.trim()});
    showToken(issued.token, "Copy this one-time enrollment token. It expires in 15 minutes.");
    byId("status").textContent = "";
  } catch (error) {
    byId("status").textContent = error.message;
  }
});
refresh();
