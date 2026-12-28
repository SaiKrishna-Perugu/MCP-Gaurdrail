(() => {
  "use strict";

  let bearerToken = "";
  let sessionUser = null;
  let oidcEnabled = false;

  const oidcLoginLink = document.getElementById("oidc-login-link");
  const logoutBtn = document.getElementById("logout-btn");
  const sessionIdentity = document.getElementById("session-identity");
  const manualTokenDetails = document.getElementById("manual-token-details");

  const jwtInput = document.getElementById("jwt-input");
  const setTokenBtn = document.getElementById("set-token-btn");
  const clearTokenBtn = document.getElementById("clear-token-btn");
  const authStatusPill = document.getElementById("auth-status-pill");
  const statusBanner = document.getElementById("status-banner");

  const approvalFilter = document.getElementById("approval-status-filter");
  const refreshApprovalsBtn = document.getElementById("refresh-approvals-btn");
  const approvalsList = document.getElementById("approvals-list");

  const refreshIncidentsBtn = document.getElementById("refresh-incidents-btn");
  const incidentsTbody = document.getElementById("incidents-tbody");

  const refreshAuditBtn = document.getElementById("refresh-audit-btn");
  const verifyAuditBtn = document.getElementById("verify-audit-btn");
  const auditVerifyBadge = document.getElementById("audit-verify-badge");
  const auditTbody = document.getElementById("audit-tbody");

  function setBanner(message, kind) {
    if (!message) {
      statusBanner.className = "banner hidden";
      statusBanner.textContent = "";
      return;
    }
    const tone = kind === "err" ? "banner-err" : kind === "ok" ? "banner-ok" : "banner-info";
    statusBanner.className = "banner " + tone;
    statusBanner.textContent = message;
  }

  function isAuthenticated() {
    return Boolean(bearerToken || sessionUser);
  }

  function updateAuthStatus() {
    if (bearerToken) {
      authStatusPill.className = "pill pill-ok";
      authStatusPill.textContent = "Token active (memory)";
    } else if (sessionUser) {
      authStatusPill.className = "pill pill-ok";
      authStatusPill.textContent = "SSO session active";
    } else {
      authStatusPill.className = "pill pill-muted";
      authStatusPill.textContent = "Unauthenticated";
    }

    if (sessionUser) {
      const rolesText = Array.isArray(sessionUser.roles) ? sessionUser.roles.join(", ") : "";
      const identityParts = [String(sessionUser.sub || "")];
      if (sessionUser.tenant_id) {
        identityParts.push("tenant=" + String(sessionUser.tenant_id));
      }
      if (rolesText) {
        identityParts.push("roles=" + rolesText);
      }
      sessionIdentity.textContent = identityParts.join(" | ");
      sessionIdentity.classList.remove("hidden");
      logoutBtn.classList.remove("hidden");
      oidcLoginLink.classList.add("hidden");
    } else {
      sessionIdentity.textContent = "";
      sessionIdentity.classList.add("hidden");
      logoutBtn.classList.add("hidden");
      if (oidcEnabled) {
        oidcLoginLink.classList.remove("hidden");
      } else {
        oidcLoginLink.classList.add("hidden");
      }
    }
  }

  function badgeClassForStatus(status) {
    if (status === "approved" || status === "consumed" || status === "resolved") {
      return "badge badge-ok";
    }
    if (status === "pending" || status === "open") {
      return "badge badge-warn";
    }
    if (status === "rejected" || status === "expired" || status === "failed") {
      return "badge badge-err";
    }
    return "badge badge-muted";
  }

  function badgeClassForRisk(risk) {
    if (risk === "high") {
      return "badge badge-err";
    }
    if (risk === "medium") {
      return "badge badge-warn";
    }
    return "badge badge-info";
  }

  function createBadge(text, className) {
    const span = document.createElement("span");
    span.className = className;
    span.textContent = text;
    return span;
  }

  function createEmptyMessage(text) {
    const p = document.createElement("p");
    p.className = "empty-state";
    p.textContent = text;
    return p;
  }

  function createEmptyRow(colSpan, text) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = colSpan;
    td.className = "empty-cell";
    td.textContent = text;
    tr.appendChild(td);
    return tr;
  }

  async function apiFetch(path, options) {
    const reqOptions = options || {};
    if (!reqOptions.allowUnauthenticated && !isAuthenticated()) {
      throw new Error("Sign in with SSO or set a Bearer JWT token first.");
    }
    const headers = {
      "X-Requested-With": "mcp-guardrail-ui",
    };
    if (bearerToken) {
      headers.Authorization = "Bearer " + bearerToken;
    }
    if (reqOptions.body !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    const resp = await fetch(path, {
      method: reqOptions.method || "GET",
      headers,
      body: reqOptions.body !== undefined ? JSON.stringify(reqOptions.body) : undefined,
      credentials: "same-origin",
    });

    const text = await resp.text();
    let parsed = null;
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch (_err) {
        parsed = null;
      }
    }

    if (!resp.ok) {
      if (parsed && parsed.error && parsed.error.message) {
        const code = parsed.error.code ? "[" + parsed.error.code + "] " : "";
        throw new Error(code + parsed.error.message);
      }
      throw new Error("Request failed with HTTP " + String(resp.status));
    }
    return parsed;
  }

  function appendMetaItem(dl, label, value, isMono) {
    const dt = document.createElement("dt");
    dt.textContent = label;
    const dd = document.createElement("dd");
    dd.textContent = value;
    if (isMono) {
      dd.className = "mono";
    }
    dl.appendChild(dt);
    dl.appendChild(dd);
  }

  // Everything below shows text written by outsiders or the AI, so it only ever uses textContent.
  function createText(tag, text, className) {
    const el = document.createElement(tag);
    el.textContent = String(text);
    if (className) {
      el.className = className;
    }
    return el;
  }

  function createDetails(label, className) {
    const details = document.createElement("details");
    details.className = className;
    details.appendChild(createText("summary", label));
    return details;
  }

  function readable(name) {
    return String(name).replaceAll("_", " ");
  }

  function describe(item) {
    if (item === null || typeof item !== "object") {
      return String(item);
    }
    return Object.entries(item)
      .filter(([, value]) => value !== null && value !== "")
      .map(([key, value]) => {
        const text = typeof value === "object" ? JSON.stringify(value) : String(value);
        return readable(key) + ": " + text;
      })
      .join(", ");
  }

  const CHECK_LABELS = {
    logs__query_logs: "Read the logs",
    logs__get_trace: "Followed one request through the services",
    logs__list_services: "Listed the services",
    github__get_pr: "Read a pull request",
    github__get_pr_diff: "Read a code change",
    github__list_recent_commits: "Looked at recent commits",
    github__list_pr_comments: "Read comments on a pull request",
    runbooks__search_runbooks: "Searched the runbooks",
    runbooks__get_runbook: "Read a runbook",
  };

  function renderCheck(check) {
    const name = String(check.tool_name || "");
    const label = Object.hasOwn(CHECK_LABELS, name) ? CHECK_LABELS[name] : name;
    const details = createDetails(label, "finding");
    const summary = details.firstChild;
    if (check.failed) {
      summary.append(" ", createBadge("failed", "badge badge-warn"));
    }
    if (check.suspicious) {
      summary.append(" ", createBadge("suspicious text", "badge badge-err"));
    }
    const asked = describe(check.arguments || {});
    if (asked) {
      details.appendChild(createText("p", "Asked for " + asked, "finding-asked"));
    }
    details.appendChild(createText("pre", check.text || "Nothing found.", "args-pre"));
    if (check.truncated) {
      details.appendChild(createText("p", "Only the first part is shown.", "finding-asked"));
    }
    return details;
  }

  function renderFindings(data) {
    const nodes = [];
    if (data.incident_title) {
      nodes.push(createText("p", data.incident_title, "report-title"));
      nodes.push(
        createText("p", String(data.service) + " (" + String(data.severity) + ")", "finding-asked")
      );
    }
    if (data.incident_description) {
      nodes.push(createText("p", data.incident_description, "report-text"));
    }
    if (!Array.isArray(data.checks)) {
      nodes.push(
        createText(
          "p",
          "No findings are saved for this request. If it has only just appeared, close this " +
            "and open it again in a few seconds.",
          "finding-asked"
        )
      );
    } else if (data.checks.length === 0) {
      nodes.push(createText("p", "The agent asked without checking anything first.", "report-text"));
    } else {
      nodes.push(...data.checks.map(renderCheck));
    }
    return nodes;
  }

  function createFindings(approvalId) {
    const details = createDetails("What the agent found before asking", "report");
    const body = document.createElement("div");
    body.className = "report-body";
    details.appendChild(body);
    details.addEventListener("toggle", async () => {
      if (!details.open) {
        return;
      }
      body.replaceChildren(createText("p", "Loading...", "finding-asked"));
      try {
        const path = "/v1/approvals/" + encodeURIComponent(approvalId) + "/findings";
        body.replaceChildren(...renderFindings(await apiFetch(path)));
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        body.replaceChildren(createText("p", "Unable to load the findings. " + message));
      }
    });
    return details;
  }

  function renderReport(report) {
    const details = createDetails("Read the report", "report");
    const body = document.createElement("div");
    body.className = "report-body";
    const addSection = (heading, node) => {
      body.appendChild(createText("h3", heading));
      body.appendChild(node);
    };
    const addList = (heading, items) => {
      if (Array.isArray(items) && items.length > 0) {
        const list = document.createElement("ul");
        list.append(...items.map((item) => createText("li", describe(item))));
        addSection(heading, list);
      }
    };
    body.appendChild(
      createText("p", "Written by the AI. Check it before you act on it.", "finding-asked")
    );
    if (report.summary) {
      addSection("Summary", createText("p", report.summary, "report-text"));
    }
    if (report.root_cause_hypothesis) {
      addSection("Likely cause", createText("p", report.root_cause_hypothesis, "report-text"));
    }
    if (typeof report.confidence === "number") {
      const percent = String(Math.round(report.confidence * 100)) + "%";
      addSection("The assistant's own confidence", createText("p", percent));
    }
    addList("Evidence", report.evidence);
    addList("Suggested actions", report.recommended_actions);
    addList("Runbooks used", report.runbook_citations);
    addList("Warnings", report.warnings);
    details.appendChild(body);
    return details;
  }

  async function decideApproval(approvalId, action, reasonInput, approveBtn, rejectBtn) {
    approveBtn.disabled = true;
    rejectBtn.disabled = true;
    const reasonText = reasonInput.value.trim();
    const body = reasonText ? { reason: reasonText } : {};
    const path = "/v1/approvals/" + encodeURIComponent(approvalId) + "/" + action;

    try {
      const updated = await apiFetch(path, { method: "POST", body });
      setBanner(
        "Approval " + approvalId + " updated to '" + String(updated.status) + "'.",
        "ok"
      );
      await Promise.all([loadApprovals(), loadAuditEvents()]);
    } catch (err) {
      setBanner(err instanceof Error ? err.message : String(err), "err");
      approveBtn.disabled = false;
      rejectBtn.disabled = false;
    }
  }

  function renderApprovals(items) {
    if (!Array.isArray(items) || items.length === 0) {
      approvalsList.replaceChildren(createEmptyMessage("No approvals match the selected filter."));
      return;
    }

    const cards = items.map((item) => {
      const card = document.createElement("article");
      card.className = "approval-card";

      const top = document.createElement("div");
      top.className = "card-top";

      const idEl = document.createElement("strong");
      idEl.className = "mono";
      idEl.textContent = String(item.id || "");

      const badges = document.createElement("div");
      badges.className = "card-badges";
      badges.appendChild(
        createBadge(String(item.risk_level || "unknown"), badgeClassForRisk(item.risk_level))
      );
      badges.appendChild(
        createBadge(String(item.status || "unknown"), badgeClassForStatus(item.status))
      );
      top.appendChild(idEl);
      top.appendChild(badges);
      card.appendChild(top);

      const dl = document.createElement("dl");
      dl.className = "meta-list";
      appendMetaItem(dl, "tool_name", String(item.tool_name || ""), true);
      appendMetaItem(dl, "requested_by", String(item.requested_by || ""), true);
      appendMetaItem(
        dl,
        "approved_by",
        item.approved_by ? String(item.approved_by) : "-",
        true
      );
      appendMetaItem(dl, "args_hash", String(item.args_hash || ""), true);
      appendMetaItem(dl, "expires_at", String(item.expires_at || ""), true);
      if (item.reason) {
        appendMetaItem(dl, "reason", String(item.reason), false);
      }
      card.appendChild(dl);

      const warnings = Array.isArray(item.injection_warnings) ? item.injection_warnings : [];
      if (warnings.length > 0) {
        const sources = warnings.map((w) => {
          const patterns = (w.patterns || []).join(", ");
          return patterns ? `${w.source} (${patterns})` : String(w.source);
        });
        const warningEl = document.createElement("p");
        warningEl.className = "banner banner-err";
        warningEl.setAttribute("role", "alert");
        warningEl.textContent =
          "Check this request carefully. Text read during this incident looked like an attempt " +
          `to give the assistant instructions. Found in: ${sources.join("; ")}.`;
        card.appendChild(warningEl);
      }

      if (item.incident_id) {
        card.appendChild(createFindings(String(item.id)));
      }

      const pre = document.createElement("pre");
      pre.className = "args-pre";
      pre.textContent = JSON.stringify(item.args_redacted || {}, null, 2);
      card.appendChild(pre);

      const actions = document.createElement("div");
      actions.className = "card-actions";

      const reasonInput = document.createElement("input");
      reasonInput.className = "input";
      reasonInput.type = "text";
      reasonInput.placeholder = "Decision rationale (optional)";

      const isPending = item.status === "pending";
      const approveBtn = document.createElement("button");
      approveBtn.type = "button";
      approveBtn.className = "btn btn-approve";
      approveBtn.textContent = "Approve";
      approveBtn.disabled = !isPending;

      const rejectBtn = document.createElement("button");
      rejectBtn.type = "button";
      rejectBtn.className = "btn btn-reject";
      rejectBtn.textContent = "Reject";
      rejectBtn.disabled = !isPending;

      approveBtn.addEventListener("click", () => {
        void decideApproval(String(item.id), "approve", reasonInput, approveBtn, rejectBtn);
      });
      rejectBtn.addEventListener("click", () => {
        void decideApproval(String(item.id), "reject", reasonInput, approveBtn, rejectBtn);
      });

      actions.appendChild(reasonInput);
      actions.appendChild(approveBtn);
      actions.appendChild(rejectBtn);
      card.appendChild(actions);

      return card;
    });

    approvalsList.replaceChildren(...cards);
  }

  function renderIncidents(items) {
    if (!Array.isArray(items) || items.length === 0) {
      incidentsTbody.replaceChildren(createEmptyRow(7, "No incidents recorded."));
      return;
    }

    const rows = items.flatMap((inc) => {
      const tr = document.createElement("tr");

      const idTd = document.createElement("td");
      idTd.className = "mono";
      idTd.textContent = String(inc.id || "");

      const serviceTd = document.createElement("td");
      serviceTd.textContent = String(inc.service || "");

      const sevTd = document.createElement("td");
      sevTd.appendChild(
        createBadge(
          String(inc.severity || ""),
          inc.severity === "sev1" ? "badge badge-err" : "badge badge-warn"
        )
      );

      const statusTd = document.createElement("td");
      statusTd.appendChild(
        createBadge(String(inc.status || ""), badgeClassForStatus(inc.status))
      );

      const titleTd = document.createElement("td");
      titleTd.textContent = String(inc.title || "");

      const createdByTd = document.createElement("td");
      createdByTd.className = "mono";
      createdByTd.textContent = String(inc.created_by || "");

      const updatedTd = document.createElement("td");
      updatedTd.className = "mono";
      updatedTd.textContent = String(inc.updated_at || "");

      tr.appendChild(idTd);
      tr.appendChild(serviceTd);
      tr.appendChild(sevTd);
      tr.appendChild(statusTd);
      tr.appendChild(titleTd);
      tr.appendChild(createdByTd);
      tr.appendChild(updatedTd);
      if (!inc.triage_report) {
        return [tr];
      }
      const reportTd = document.createElement("td");
      reportTd.colSpan = 7;
      reportTd.appendChild(renderReport(inc.triage_report));
      const reportTr = document.createElement("tr");
      reportTr.appendChild(reportTd);
      return [tr, reportTr];
    });

    incidentsTbody.replaceChildren(...rows);
  }

  function renderAuditEvents(items) {
    if (!Array.isArray(items) || items.length === 0) {
      auditTbody.replaceChildren(createEmptyRow(8, "No audit events recorded."));
      return;
    }

    const rows = items.map((ev) => {
      const tr = document.createElement("tr");

      const seqTd = document.createElement("td");
      seqTd.className = "mono";
      seqTd.textContent = String(ev.seq !== undefined ? ev.seq : "");

      const typeTd = document.createElement("td");
      typeTd.textContent = String(ev.event_type || "");

      const actorTd = document.createElement("td");
      actorTd.className = "mono";
      actorTd.textContent = String(ev.actor_sub || "");

      const toolTd = document.createElement("td");
      toolTd.className = "mono";
      toolTd.textContent = ev.tool_name ? String(ev.tool_name) : "-";

      const decTd = document.createElement("td");
      decTd.textContent = ev.decision ? String(ev.decision) : "-";

      const argsHashTd = document.createElement("td");
      argsHashTd.className = "hash-cell";
      argsHashTd.title = ev.args_hash ? String(ev.args_hash) : "";
      argsHashTd.textContent = ev.args_hash ? String(ev.args_hash) : "-";

      const eventHashTd = document.createElement("td");
      eventHashTd.className = "hash-cell";
      eventHashTd.title = ev.event_hash ? String(ev.event_hash) : "";
      eventHashTd.textContent = ev.event_hash ? String(ev.event_hash) : "-";

      const createdTd = document.createElement("td");
      createdTd.className = "mono";
      createdTd.textContent = String(ev.created_at || "");

      tr.appendChild(seqTd);
      tr.appendChild(typeTd);
      tr.appendChild(actorTd);
      tr.appendChild(toolTd);
      tr.appendChild(decTd);
      tr.appendChild(argsHashTd);
      tr.appendChild(eventHashTd);
      tr.appendChild(createdTd);
      return tr;
    });

    auditTbody.replaceChildren(...rows);
  }

  function renderVerifyBadge(result) {
    const isValid = Boolean(result && result.valid);
    auditVerifyBadge.className = "verify-badge " + (isValid ? "verify-ok" : "verify-err");

    const fields = [
      ["valid", String(isValid)],
      ["checked_count", String(result.checked_count !== undefined ? result.checked_count : 0)],
      ["broken_seq", result.broken_seq !== null && result.broken_seq !== undefined ? String(result.broken_seq) : "none"],
      ["tenant_id", String(result.tenant_id || "")],
    ];

    const nodes = fields.map(([key, val]) => {
      const span = document.createElement("span");
      span.className = "mono";
      span.textContent = key + "=" + val;
      return span;
    });
    auditVerifyBadge.replaceChildren(...nodes);
  }

  async function loadApprovals() {
    if (!isAuthenticated()) {
      approvalsList.replaceChildren(createEmptyMessage("Sign in or set a Bearer JWT to load approvals."));
      return;
    }
    const statusVal = approvalFilter.value;
    const path =
      statusVal && statusVal !== "all"
        ? "/v1/approvals?status=" + encodeURIComponent(statusVal)
        : "/v1/approvals";
    try {
      const data = await apiFetch(path);
      renderApprovals(data);
    } catch (err) {
      setBanner(err instanceof Error ? err.message : String(err), "err");
      approvalsList.replaceChildren(createEmptyMessage("Unable to load approvals."));
    }
  }

  async function loadIncidents() {
    if (!isAuthenticated()) {
      incidentsTbody.replaceChildren(createEmptyRow(7, "Sign in or set a Bearer JWT to load incidents."));
      return;
    }
    try {
      const data = await apiFetch("/v1/incidents");
      renderIncidents(data);
    } catch (err) {
      setBanner(err instanceof Error ? err.message : String(err), "err");
      incidentsTbody.replaceChildren(createEmptyRow(7, "Unable to load incidents."));
    }
  }

  async function loadAuditEvents() {
    if (!isAuthenticated()) {
      auditTbody.replaceChildren(createEmptyRow(8, "Sign in or set a Bearer JWT to load audit events."));
      return;
    }
    try {
      const data = await apiFetch("/v1/audit/events?limit=100");
      renderAuditEvents(data);
    } catch (err) {
      setBanner(err instanceof Error ? err.message : String(err), "err");
      auditTbody.replaceChildren(createEmptyRow(8, "Unable to load audit events."));
    }
  }

  async function verifyAuditChain() {
    try {
      const result = await apiFetch("/v1/audit/verify", { method: "POST" });
      renderVerifyBadge(result);
      setBanner(
        result.valid
          ? "Audit hash chain verified (" + String(result.checked_count) + " events)."
          : "Audit hash chain integrity failure at seq " + String(result.broken_seq) + ".",
        result.valid ? "ok" : "err"
      );
    } catch (err) {
      setBanner(err instanceof Error ? err.message : String(err), "err");
    }
  }

  async function refreshAll() {
    setBanner("", "info");
    await Promise.all([loadApprovals(), loadIncidents(), loadAuditEvents()]);
  }

  function applyToken() {
    const raw = jwtInput.value.trim();
    const normalized = raw.toLowerCase().startsWith("bearer ") ? raw.slice(7).trim() : raw;
    if (!normalized) {
      setBanner("Paste a non-empty Bearer JWT token.", "err");
      return;
    }
    bearerToken = normalized;
    jwtInput.value = "";
    updateAuthStatus();
    void refreshAll();
  }

  function resetPanelsToUnauthenticated() {
    auditVerifyBadge.className = "verify-badge hidden";
    auditVerifyBadge.replaceChildren();
    approvalsList.replaceChildren(createEmptyMessage("Sign in or set a Bearer JWT to load approvals."));
    incidentsTbody.replaceChildren(createEmptyRow(7, "Sign in or set a Bearer JWT to load incidents."));
    auditTbody.replaceChildren(createEmptyRow(8, "Sign in or set a Bearer JWT to load audit events."));
  }

  function clearToken() {
    bearerToken = "";
    jwtInput.value = "";
    updateAuthStatus();
    setBanner("", "info");
    if (!isAuthenticated()) {
      resetPanelsToUnauthenticated();
    } else {
      void refreshAll();
    }
  }

  async function logoutSession() {
    logoutBtn.disabled = true;
    try {
      await fetch("/v1/auth/logout", {
        method: "POST",
        headers: {
          "X-Requested-With": "mcp-guardrail-ui",
        },
        credentials: "same-origin",
      });
    } catch (_err) {
      // Clear local UI state even if network request fails.
    } finally {
      logoutBtn.disabled = false;
    }
    bearerToken = "";
    sessionUser = null;
    jwtInput.value = "";
    updateAuthStatus();
    resetPanelsToUnauthenticated();
    setBanner("Signed out and revoked session token.", "info");
  }

  async function initAuth() {
    try {
      const cfgResp = await fetch("/v1/auth/config", { credentials: "same-origin" });
      if (cfgResp.ok) {
        const cfg = await cfgResp.json();
        oidcEnabled = Boolean(cfg && cfg.oidc_enabled);
        if (oidcEnabled) {
          oidcLoginLink.classList.remove("hidden");
          manualTokenDetails.open = false;
          const meResp = await fetch("/v1/auth/me", {
            credentials: "same-origin",
            headers: { "X-Requested-With": "mcp-guardrail-ui" },
          });
          if (meResp.ok) {
            sessionUser = await meResp.json();
            updateAuthStatus();
            await refreshAll();
            return;
          }
        }
      }
    } catch (_err) {
      // Fall back to unauthenticated manual token mode.
    }
    updateAuthStatus();
  }

  setTokenBtn.addEventListener("click", applyToken);
  clearTokenBtn.addEventListener("click", clearToken);
  logoutBtn.addEventListener("click", () => {
    void logoutSession();
  });
  jwtInput.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      event.preventDefault();
      applyToken();
    }
  });

  approvalFilter.addEventListener("change", () => {
    void loadApprovals();
  });
  refreshApprovalsBtn.addEventListener("click", () => {
    setBanner("", "info");
    void loadApprovals();
  });
  refreshIncidentsBtn.addEventListener("click", () => {
    setBanner("", "info");
    void loadIncidents();
  });
  refreshAuditBtn.addEventListener("click", () => {
    setBanner("", "info");
    void loadAuditEvents();
  });
  verifyAuditBtn.addEventListener("click", () => {
    void verifyAuditChain();
  });

  updateAuthStatus();
  void initAuth();
})();
