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
  const rows = findings.map((item) => {
    const row = node("details");
    const summary = node("summary");
    summary.append(node("span", item.severity, "severity " + item.severity), node("strong", item.title),
      node("small", [item.endpoint, item.harness, item.file].join(" · ")));
    const evidence = node("div", undefined, "evidence");
    const basis = item.evidence_basis === "filesystem_observation" ? "Local filesystem observation" : "Configuration file observation";
    evidence.append(node("code", [item.rule, item.scope, item.field].join(" · ")),
      node("p", "Evidence · " + basis),
      node("p", item.why), node("p", "Remediation · " + item.fix));
    const status = {confirmed_active: "Confirmed active", confirmed_inactive: "Confirmed inactive"};
    evidence.append(node("p", "Verification · " + (status[item.effective_status] || "Unverified")));
    if (item.review) evidence.append(node("p", item.review.note + " · " + item.review.by + " · " + when(item.review.at)));
    if (data.admin && item.can_review) evidence.append(reviewForm(item));
    for (const control of item.controls) evidence.append(node("p", "Observed · " + control.value));
    const history = ["First seen " + when(item.first_seen), "Last seen " + when(item.last_seen)];
    if (item.resolved_at) history.push("Resolved " + when(item.resolved_at));
    if (item.superseded_at) history.push("Superseded by a collector upgrade " + when(item.superseded_at));
    evidence.append(node("p", history.join(" · ")));
    row.append(summary, evidence);
    return row;
  });
  byId("finding-list").replaceChildren(...rows);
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
      item.stale ? "Stale" : "", item.scan_status || "Awaiting first scan"
    ].filter(Boolean).join(" · ");
    row.append(node("td", item.label), node("td", state), node("td", when(item.last_success)),
      node("td", when(item.last_received)),
      node("td", item.expected_count == null ? "Unverified" : item.coverage + " / " + item.expected_count));
    const action = node("td");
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
    byId("status").textContent = "";
  } catch (error) {
    if (version === requestVersion) byId("status").textContent = error.message;
  }
}

function showView(section) {
  for (const item of ["findings", "endpoints"]) {
    byId(item).hidden = item !== section;
    byId(item + "-tab").setAttribute("aria-pressed", String(item === section));
  }
}

for (const section of ["findings", "endpoints"]) {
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
