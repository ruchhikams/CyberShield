const NAV = [
  ["overview", "Home", "grid"],
  ["agents", "AI Agents", "bot"],
  ["discover", "Discover Agents", "search"],
  ["investigations", "Investigations", "crosshair"],
  ["collaboration", "Live Collaboration", "network"],
  ["reports", "Security Reports", "file"],
  ["trust", "Trust Centre", "shield"],
  ["simulator", "Attack Simulator", "flask"],
  ["knowledge", "Knowledge Centre", "book"],
  ["control", "Settings & Control", "sliders"]
];
const ICONS = {
  grid: '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/>',
  bot: '<rect x="5" y="7" width="14" height="13" rx="3"/><path d="M12 3v4M9 12h.01M15 12h.01M9 16h6M3 12h2M19 12h2"/>',
  search: '<circle cx="10.8" cy="10.8" r="6.8"/><path d="m16 16 4.5 4.5"/>',
  crosshair: '<circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="3"/><path d="M12 2v2M22 12h-2M12 22v-2M2 12h2"/>',
  network: '<circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="18" r="2.5"/><circle cx="19" cy="18" r="2.5"/><path d="m10.8 7.2-4.5 8.5m6.9-8.5 4.5 8.5M7.5 18h9"/>',
  file: '<path d="M13 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V10z"/><path d="M13 3v7h7M8 14h8M8 17h6"/>',
  shield: '<path d="M12 3 20 6v6c0 5-3.4 8.2-8 10-4.6-1.8-8-5-8-10V6z"/><path d="m9 12 2 2 4-4"/>',
  flask: '<path d="M9 3h6M10 3v6l-5 9a2 2 0 0 0 1.8 3h10.4a2 2 0 0 0 1.8-3l-5-9V3M8 15h8"/>',
  book: '<path d="M4 5.5A2.5 2.5 0 0 1 6.5 3H20v17H6.5A2.5 2.5 0 0 1 4 17.5z"/><path d="M4 5.5v12M8 7h8M8 11h8"/>',
  sliders: '<path d="M4 7h9M17 7h3M4 17h3M11 17h9"/><circle cx="15" cy="7" r="2"/><circle cx="9" cy="17" r="2"/>',
  bell: '<path d="M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9M10 21h4"/>',
  users: '<path d="M16 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2M10 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8ZM20 8v6m3-3h-6"/>',
  activity: '<path d="M3 12h4l3-8 4 16 3-8h4"/>',
  check: '<path d="m5 12 4 4L19 6"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  alert: '<path d="M10.3 4.3 2.8 17.2A2 2 0 0 0 4.5 20h15a2 2 0 0 0 1.7-2.8L13.7 4.3a2 2 0 0 0-3.4 0ZM12 9v4m0 3h.01"/>'
};
const icon = (name) => `<svg class="icon" viewBox="0 0 24 24" aria-hidden="true">${ICONS[name] || ICONS.grid}</svg>`;
const esc = (value) => String(value ?? "").replace(/[&<>"']/g, (char) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[char]);
const $ = (id) => document.getElementById(id);
const savedToken = sessionStorage.getItem("cybershield-token") || "";
const state = { data: null, page: "overview", token: savedToken, username: sessionStorage.getItem("cybershield-username") || (savedToken ? "admin" : ""), role: sessionStorage.getItem("cybershield-role") || (savedToken ? "admin" : ""), sessionValidated: false, authMode: "login", loading: true, filter: "", capability: "", matches: [], selectedTask: null, attackResult: null, knowledgeQuery: "", knowledgeResults: [], knowledgeSearched: false, sidebarCollapsed: localStorage.getItem("cybershield-sidebar") === "1", pending: false };
const agentColors = ["#76a0ff", "#48d4c8", "#b49aff", "#f0b768", "#f17f9a"];
const scenarios = {
  "Suspicious login activity": "203.0.113.66 failed_login x240\n203.0.113.66 login_success x1",
  "Unusual network traffic": "198.51.100.23 outbound_mb x900\n192.0.2.11 outbound_mb x12",
  "Possible malware activity": "203.0.113.66 failed_login x240\n198.51.100.23 outbound_mb x900",
  "Vulnerability assessment": "web-01 outdated_tls CVSS 9.1\ndb-01 default_password CVSS 8.0"
};
const titleFor = (key) => NAV.find(([id]) => id === key)?.[1] || "Overview";
const statusTag = (value) => `<span class="status ${esc(String(value || "").toLowerCase())}">${esc(value || "unknown")}</span>`;
const timeAgo = (timestamp) => {
  const seconds = Math.max(0, Math.floor(Date.now() / 1000 - Number(timestamp || 0)));
  if (seconds < 60) return "just now";
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
};
const agentName = (id) => state.data?.agents?.find((agent) => agent.id === id)?.name || id || "System";
const agentStatus = (agent) => agent.status === "active" && !agent.online ? "paused" : agent.status;
const AGENT_LINES = {
  ThreatHunter: "I find suspicious activity.",
  VulnScanner: "I find security weaknesses.",
  TrustGuard: "I verify what can be trusted."
};
const blinkSchedules = new Map();
function blinkStyle(instanceKey) {
  const key = String(instanceKey);
  let schedule = blinkSchedules.get(key);
  if (!schedule) {
    const duration = 2.8 + Math.random() * 4.2;
    schedule = { duration, phase: Math.random() * duration };
    blinkSchedules.set(key, schedule);
  }
  const elapsed = (performance.now() / 1000 + schedule.phase) % schedule.duration;
  return `--blink-duration:${schedule.duration.toFixed(2)}s;--blink-delay:-${elapsed.toFixed(2)}s`;
}
function agentRole(agent) {
  const name = String(agent?.name || "").toLowerCase();
  const capabilities = agent?.capabilities || [];
  if (name.includes("threat") || capabilities.includes("log_analysis")) return "hunter";
  if (name.includes("vuln") || capabilities.includes("vulnerability_analysis")) return "scanner";
  if (name.includes("trust") || capabilities.includes("validation")) return "guard";
  return "other";
}
function agentCharacter(agent, mood = "idle", size = "medium", instanceKey = agent?.id || agent?.name || "agent") {
  const role = agentRole(agent);
  const art = {
    hunter: `<path class="creature-shape" d="M22 79c-8-6-10-17-7-28 3-10 10-16 19-19 1-11 8-18 18-18 8 0 14 4 17 11 11-2 22 3 28 12 7 10 7 24 1 34-6 11-18 16-36 16H42c-8 0-15-3-20-8Z"/><path class="ear-shape" d="M27 39c-7-8-5-18 2-23 7 5 9 12 6 20m48 2c3-10 12-14 20-10 0 8-6 15-15 16"/><ellipse class="eye" cx="44" cy="55" rx="5" ry="7"/><ellipse class="eye" cx="72" cy="55" rx="5" ry="7"/><circle class="pupil" cx="46" cy="56" r="2"/><circle class="pupil" cx="74" cy="56" r="2"/><path class="smile" d="M52 70q7 7 14 0"/><ellipse class="blush" cx="31" cy="66" rx="5" ry="3"/><ellipse class="blush" cx="85" cy="66" rx="5" ry="3"/><path class="scan-beam" d="M91 33h16m-9-8 8 8-8 8"/>`,
    scanner: `<path class="creature-shape" d="M19 48c0-18 14-31 32-31h18c19 0 32 13 32 31v17c0 18-14 30-32 30H51c-18 0-32-12-32-30Z"/><path class="visor" d="M28 49c0-7 5-12 12-12h40c7 0 12 5 12 12v10c0 7-5 12-12 12H40c-7 0-12-5-12-12Z"/><path class="scan-line" d="M36 44h48"/><circle class="visor-eye" cx="48" cy="54" r="4"/><circle class="visor-eye" cx="72" cy="54" r="4"/><path class="smile" d="M52 80q8 5 16 0"/><path class="pixel" d="M22 37h5m-5 6h3m69 29h5m-5 6h3"/>`,
    guard: `<path class="creature-shape" d="M19 71c-4-15 2-30 14-37 4-15 18-24 33-21 10 2 16 8 19 17 14 4 23 17 20 32-2 17-15 27-34 27H42c-12 0-20-6-23-18Z"/><ellipse class="eye" cx="44" cy="56" rx="4" ry="6"/><ellipse class="eye" cx="69" cy="56" rx="4" ry="6"/><path class="smile" d="M49 72q7 7 14 0"/><path class="shield-badge" d="M86 64v16l11 5 11-5V64l-11-5z"/><path class="shield-check" d="m92 71 4 4 7-8"/><ellipse class="blush" cx="33" cy="68" rx="5" ry="3"/>`,
    other: `<path class="creature-shape" d="M19 68c-5-18 7-34 24-36 8-13 26-16 38-6 14-1 25 11 23 25 9 14 0 34-18 37H43c-13 0-21-7-24-20Z"/><circle class="eye" cx="46" cy="56" r="4"/><circle class="eye" cx="71" cy="56" r="4"/><path class="smile" d="M52 71q7 6 14 0"/><path class="sparkle" d="m94 23 2 5 5 2-5 2-2 5-2-5-5-2 5-2z"/>`
  }[role];
  return `<span class="companion companion--${role} companion--${size} mood--${mood}" style="${blinkStyle(instanceKey)}" role="img" aria-label="${esc(agent?.name || "AI agent")} companion"><svg viewBox="0 0 128 112" aria-hidden="true">${art}</svg></span>`;
}
function agentLine(agent) {
  return AGENT_LINES[agent.name] || agent.description || "A thoughtful specialist in your AI security team.";
}
const nonTestAgents = () => (state.data?.agents || []).filter((agent) => !agent.test_account);
const tasks = () => state.data?.tasks || [];
const auditRows = () => state.data?.audit || [];
const tasksForReport = () => tasks().filter((task) => task.report && task.report.findings);

function toast(message, kind = "success") {
  const node = document.createElement("div");
  node.className = `toast ${kind}`;
  node.textContent = message;
  $("toast-region").append(node);
  window.setTimeout(() => node.remove(), 4200);
}

async function request(path, options = {}) {
  const headers = new Headers(options.headers || {});
  if (options.body && !(options.body instanceof FormData)) headers.set("Content-Type", "application/json");
  if (state.token) headers.set("Authorization", `Bearer ${state.token}`);
  let response;
  try {
    response = await fetch(`/api/${path}`, { ...options, headers });
  } catch (error) {
    throw new Error(`Could not reach CyberShield: ${error.message}`);
  }
  const text = await response.text();
  let body;
  try { body = text ? JSON.parse(text) : {}; } catch { body = { detail: text || "Unexpected server response" }; }
  if (!response.ok) {
    const message = body.detail || `Request failed (${response.status})`;
    if (response.status === 401 && path !== "login" && path !== "signup") {
      if (state.token) expireSession();
      else showAuthForm("login");
    }
    throw new Error(message);
  }
  return body;
}

async function refresh({ quiet = false } = {}) {
  if (!state.token) {
    state.loading = false;
    render();
    return;
  }
  try {
    if (!state.sessionValidated) {
      const session = await request("session");
      state.username = session.username;
      state.role = session.role;
      state.sessionValidated = true;
      sessionStorage.setItem("cybershield-username", state.username);
      sessionStorage.setItem("cybershield-role", state.role);
    }
    const next = await request("state");
    const changed = JSON.stringify(next) !== JSON.stringify(state.data);
    state.data = next;
    state.loading = false;
    $("top-status").textContent = next.stopped ? "Emergency stop active" : "Network healthy";
    $("side-status").textContent = next.stopped ? "Execution paused" : `${next.agents.filter((a) => a.status === "active" && !a.test_account).length} agents ready`;
    const dot = document.querySelector(".network-pill .live-dot");
    if (dot) dot.classList.toggle("warn", next.stopped);
    if (changed && !document.activeElement?.matches("input, textarea, select")) render();
    if (!changed && !quiet && !state.data) render();
  } catch (error) {
    state.loading = false;
    $("top-status").textContent = "Service unavailable";
    const dot = document.querySelector(".network-pill .live-dot");
    if (dot) dot.classList.add("warn");
    if (!quiet) toast(error.message, "error");
    if (!state.data) render();
  }
}

function setPage(page, syncUrl = true) {
  if (!state.token) {
    state.authMode = "login";
    render();
    return;
  }
  if (!NAV.some(([id]) => id === page)) page = "overview";
  state.page = page;
  state.filter = "";
  state.capability = "";
  state.matches = [];
  state.attackResult = null;
  if (syncUrl) history.pushState(null, "", `#${page}`);
  $("sidebar").classList.remove("mobile-open");
  $("modal-root").innerHTML = "";
  render();
}

function pageHeading(eyebrow, title, subtitle, actions = "") {
  return `<div class="page-heading"><div><p class="eyebrow">${eyebrow}</p><h1>${title}</h1>${subtitle ? `<p>${subtitle}</p>` : ""}</div>${actions ? `<div class="heading-actions">${actions}</div>` : ""}</div>`;
}

function cardHead(title, subtitle = "", action = "") {
  return `<div class="card-head"><div><h2>${title}</h2>${subtitle ? `<p>${subtitle}</p>` : ""}</div>${action}</div>`;
}

function emptyState(title, text) {
  return `<div class="empty-state"><strong>${title}</strong>${text}</div>`;
}

function agentCard(agent, index = 0) {
  return `<article class="agent-card agent-card--${agentRole(agent)}">
    <div class="agent-card-top"><span class="agent-owner">${esc(agent.owner || "Verified owner")}</span>${statusTag(agentStatus(agent))}</div>
    <div class="agent-card-portrait">${agentCharacter(agent, "idle", "large", `agent-card-${agent.id}`)}</div>
    <h3>${esc(agent.name)}</h3>
    <p class="agent-description">${esc(agentLine(agent))}</p>
    <div class="capability-list">${(agent.capabilities || []).slice(0, 3).map((cap) => `<span class="tag">${esc(cap.replaceAll("_", " "))}</span>`).join("")}</div>
    <div class="agent-meta"><span class="trust-inline">${Number(agent.reputation || 0).toFixed(0)}<small>trust score</small></span><button class="text-button" data-profile="${esc(agent.id)}">Meet ${esc(agent.name)} ↗</button></div>
  </article>`;
}

function statCard(label, value, foot, symbol, color) {
  return `<article class="card stat-card" style="--tone:${color};--glow:${color}20"><div class="stat-top"><span>${label}</span><span class="stat-icon">${icon(symbol)}</span></div><div class="stat-value">${value}</div><div class="stat-foot">${foot}</div></article>`;
}

function activityList(rows, limit = 6) {
  if (!rows.length) return emptyState("No activity yet", "New security events will appear here.");
  return `<div class="activity-list">${rows.slice(0, limit).map((row) => `<div class="activity-item"><span class="activity-marker" style="--marker:${row.kind === "attack" || row.kind === "rejected_message" ? "var(--amber)" : "var(--blue)"}"></span><div class="activity-text"><strong>${esc(row.kind.replaceAll("_", " "))}</strong> · ${esc(agentName(row.actor))}<br>${esc(row.detail)}</div><span class="activity-time">${timeAgo(row.ts)}</span></div>`).join("")}</div>`;
}

function findingsChart() {
  const findings = tasksForReport().flatMap((task) => task.report.findings || []);
  const categories = [
    ["Network signals", findings.filter((item) => item.kind === "ip").length],
    ["System weaknesses", findings.filter((item) => item.kind === "vuln").length]
  ];
  const max = Math.max(...categories.map((item) => item[1]), 1);
  return `<div class="chart-bars">${categories.map(([label, value]) => `<div class="chart-row"><span>${label}</span><div class="chart-track"><div class="chart-fill" style="width:${Math.max(value ? 5 : 0, value / max * 100)}%"></div></div><span class="chart-count">${value}</span></div>`).join("")}</div>`;
}

function investigationRows(list) {
  if (!list.length) return emptyState("No investigations yet", "Start one to see your AI agents work together.");
  return list.slice(0, 5).map((task) => `<div class="table-row"><div><strong>${esc(task.title)}</strong><div class="field-hint">Investigation #${task.id}</div></div><div>${statusTag(task.status)}</div><div>${task.report?.findings?.length || 0} verified</div><button class="text-button" data-task="${task.id}" data-page="reports">View report ↗</button></div>`).join("");
}

function renderOverview() {
  const allAgents = nonTestAgents();
  const coreNames = ["ThreatHunter", "VulnScanner", "TrustGuard"];
  const agents = coreNames.map((name) => allAgents.find((agent) => agent.name === name)).filter(Boolean);
  const activeInvestigations = tasks().filter((task) => ["queued", "running"].includes(task.status)).length;
  const findings = tasksForReport().flatMap((task) => task.report.findings || []);
  const threats = findings.filter((finding) => finding.kind === "ip").length;
  const trust = allAgents.length ? Math.round(allAgents.reduce((total, agent) => total + agent.reputation, 0) / allAgents.length) : 0;
  return `<section class="home-showcase">
      <div class="home-showcase-heading"><span class="eyebrow">CYBERSHIELD · LIVE TEAM</span><h1>Your AI team is ready.</h1></div>
      <div class="home-companion-grid">${agents.map((agent) => `<article class="home-companion home-companion--${agentRole(agent)}">
        <div class="home-companion-art">${agentCharacter(agent, "idle", "hero", `home-${agent.id}`)}</div>
        <h2>${esc(agent.name)}</h2><p>${esc(AGENT_LINES[agent.name] || agentLine(agent))}</p>
        <span class="online-label ${agent.online ? "is-online" : "is-offline"}"><i></i>${agent.online ? "Online" : "Offline"}</span>
      </article>`).join("") || emptyState("No registered agents", "The team will appear here when agents join the network.")}
      </div>
      <button class="button button-primary home-start-button" data-page="investigations">${icon("crosshair")} Start an investigation</button>
    </section>
    <section class="home-stats" aria-label="Network statistics">
      <div class="home-stat"><span class="home-stat-dot dot-blue"></span><span><strong>${activeInvestigations}</strong><small>Active investigations</small></span></div>
      <div class="home-stat"><span class="home-stat-dot dot-lavender"></span><span><strong>${threats}</strong><small>Threats detected</small></span></div>
      <div class="home-stat"><span class="home-stat-dot dot-mint"></span><span><strong>${trust}<small class="stat-out-of">/100</small></strong><small>Network trust score</small></span></div>
    </section>
    <section class="card home-activity">${cardHead("Recent activity", "Latest changes in your network.")}<div class="card-body">${activityList(auditRows(), 4)}</div></section>`;
}

function quickAction(symbol, label, sub, page) {
  return `<button class="quick-action" data-page="${page}"><span>${icon(symbol)}</span><span><strong>${label}</strong><small>${sub}</small></span></button>`;
}

function renderAgents() {
  const agents = nonTestAgents().filter((agent) => `${agent.name} ${agent.owner} ${agent.description} ${(agent.capabilities || []).join(" ")}`.toLowerCase().includes(state.filter.toLowerCase()));
  const actions = `<button class="button button-primary" data-page="discover">${icon("search")} Find an agent</button>`;
  return `${pageHeading("YOUR AGENT NETWORK", "Meet the specialists.", "Every profile shows what an agent does, who owns it and how its work has been checked.", actions)}
    <div class="toolbar"><div class="input-wrap">${icon("search")}<input class="field" data-filter placeholder="Search by name, skill or owner" value="${esc(state.filter)}" aria-label="Search agents"></div><span class="tag">${agents.length} agents</span></div>
    <div class="agent-grid agent-directory">${agents.map(agentCard).join("") || emptyState("No agents match that search", "Try a different name or capability.")}</div>`;
}

function renderDiscover() {
  const capabilities = [...new Set(nonTestAgents().flatMap((agent) => agent.capabilities || []))];
  const collaborationCapabilities = ["log_analysis", "vulnerability_analysis", "validation"];
  const options = capabilities.map((cap) => `<option value="${esc(cap)}" ${state.capability === cap ? "selected" : ""}>${esc(cap.replaceAll("_", " "))}</option>`).join("");
  const results = state.matches.length ? state.matches.map((match) => {
    const agent = state.data.agents.find((item) => item.id === match.agent_id);
    if (!agent) return "";
    const canCollaborate = collaborationCapabilities.includes(match.capability);
    return `<article class="card match-card">${agentCardCompact(agent)}<div class="match-reason"><strong>Why this match</strong>${esc(match.why)}</div><div class="score-large">${Number(agent.reputation).toFixed(0)}<small style="font:400 9px 'DM Sans';color:var(--muted)"> /100</small><br>${statusTag(agent.status)}</div>${canCollaborate ? `<button class="button button-primary button-small" data-collaborate="${esc(match.capability)}">Start team investigation</button>` : `<span class="field-hint">This skill is not part of the current three-agent workflow.</span>`}</article>`;
  }).join("") : state.capability ? emptyState("No matching agent found", "Try another skill, or check that an active verified agent has that capability.") : "";
  return `${pageHeading("FIND A SPECIALIST", "Who can help with your task?", "Describe what you need. CyberShield searches the live agent directory and shows why each specialist is a match.")}
    <section class="discovery-hero"><h2>What would you like help with?</h2><p>Search using everyday language, then choose the skill that best fits your request. Team investigations currently use network analysis, vulnerability checks and independent verification.</p>
      <form class="discovery-search" id="discover-form"><input id="discover-query" class="field" placeholder="e.g. analyse suspicious network traffic" value="${esc(state.filter)}" aria-label="Describe what you need"><select class="select" id="discover-capability" aria-label="Choose a capability"><option value="">Choose a capability</option>${options}</select><button class="button button-primary" type="submit">${icon("search")} Find an agent</button></form>
    </section>
    ${state.capability ? `<div class="card">${cardHead(`Best matches for “${esc(state.capability.replaceAll("_", " "))}”`, "Matches come from the current agent directory and availability.")}<div class="card-body">${results}</div></div>` : `<div class="card">${cardHead("Popular capabilities", "Choose one to search the live network.")}<div class="card-body"><div class="capability-list">${capabilities.map((cap) => `<button class="tag capability-choice" data-capability="${esc(cap)}">${esc(cap.replaceAll("_", " "))} ↗</button>`).join("") || emptyState("No agent skills listed", "Register an agent to make its skills discoverable.")}</div></div></div>`}`;
}

function agentCardCompact(agent) {
  return `<div class="match-agent">${agentCharacter(agent, "thinking", "small", `discovery-${agent.id}`)}<div class="agent-name"><strong>${esc(agent.name)}</strong><small>${esc(agent.owner || "Verified owner")}</small></div></div>`;
}

async function findAgents(capability) {
  if (!capability) { toast("Choose an agent skill to search.", "error"); return; }
  state.capability = capability;
  try {
    state.matches = await request(`discover?capability=${encodeURIComponent(capability)}`);
    render();
  } catch (error) {
    state.matches = [];
    render();
    toast(error.message, "error");
  }
}

function renderInvestigations() {
  const taskOptions = Object.keys(scenarios).map((label) => `<option value="${esc(label)}">${esc(label)}</option>`).join("");
  return `${pageHeading("INVESTIGATIONS", "What should your AI team investigate?", "Add a title and optional context or evidence.")}
    <div class="investigation-frame">
      <form class="card form-card investigation-form" id="investigation-form">
        <div class="form-grid">
          <label class="field-group full"><span class="field-label">Investigation title</span><input class="field" name="title" required minlength="3" maxlength="160" placeholder="e.g. Review unusual sign-in activity"></label>
          <label class="field-group full"><span class="field-label">Sample scenario</span><select class="select" name="scenario" id="scenario-select"><option value="">Choose a scenario</option>${taskOptions}</select></label>
          <label class="field-group full"><span class="field-label">Context <small>Optional</small></span><textarea class="textarea" name="description" maxlength="2000" placeholder="What should the team know?"></textarea></label>
          <label class="field-group full"><span class="field-label">Evidence <small>Optional</small></span><textarea class="textarea" name="network_log" maxlength="20000" placeholder="Add synthetic events or evidence notes..."></textarea><span class="field-hint">Notes are saved with the task; demo analysis uses built-in synthetic data.</span></label>
          <div class="field-group full"><button class="button button-primary" type="submit" ${state.pending || state.data?.stopped ? "disabled" : ""}>${icon("crosshair")} Start investigation</button></div>
        </div>
      </form>
    </div>`;
}

async function startInvestigation(formData) {
  const title = formData.get("title").trim();
  if (title.length < 3) { toast("Add a title with at least 3 characters.", "error"); return; }
  const body = Object.fromEntries(formData.entries());
  state.pending = true;
  render();
  try {
    const result = await request("tasks", { method: "POST", body: JSON.stringify(body) });
    toast(`Investigation #${result.task_id} started.`);
    state.selectedTask = result.task_id;
    setPage("collaboration");
    await refresh({ quiet: true });
  } catch (error) {
    toast(error.message, "error");
  } finally {
    state.pending = false;
    render();
  }
}

function currentTask() {
  return tasks().find((task) => task.id === Number(state.selectedTask)) || tasks().find((task) => task.status === "running") || tasks()[0] || null;
}

function agentProgressCard(member, task, messages, report) {
  const agent = (state.data?.agents || []).find((item) => item.id === member.agent_id);
  if (!agent) return "";
  const ownMessages = messages.filter((message) => message.sender === member.agent_id);
  const reportMessage = ownMessages.find((message) => message.type === "report");
  const isGuard = member.capability === "validation";
  const validationMessages = messages.filter((message) => message.type === "validation" && (isGuard ? message.sender === member.agent_id : message.receiver === member.agent_id));
  const validationMessage = validationMessages[0];
  const completed = task.status === "completed";
  const cancelled = task.status === "cancelled";
  const sharedFinding = !isGuard && Boolean(reportMessage);
  const activity = cancelled ? "Stopped" : completed ? isGuard ? "Evidence checks complete" : "Analysis complete" : task.status === "queued" ? "Waiting to start" : isGuard ? validationMessage ? "Verifying findings" : "Waiting for agent reports" : reportMessage ? "Finding submitted for verification" : member.capability === "log_analysis" ? "Checking network signals" : "Checking system weaknesses";
  const submittedFindings = reportMessage?.payload?.findings || [];
  const latest = isGuard
    ? completed ? `Verified ${report.findings?.length || 0} findings · rejected ${report.contradictions?.length || 0} claims` : validationMessage ? `Verified ${validationMessage.payload?.accepted || 0} · rejected ${validationMessage.payload?.rejected || 0}` : "Evidence check is in progress"
    : submittedFindings.length ? `${submittedFindings[submittedFindings.length - 1].ref}: ${submittedFindings[submittedFindings.length - 1].note}` : "No finding submitted yet";
  const agentDone = completed || sharedFinding;
  const progressClass = task.status === "running" && !agentDone ? "progress-active" : "";
  const progressLabel = cancelled ? "Stopped" : completed ? "Done" : sharedFinding ? "Sent" : task.status === "queued" ? "Queued" : "Working";
  const mood = completed ? "celebrating" : task.status === "running" && !agentDone ? "working" : "idle";
  return `<article class="collab-agent-card"><div class="collab-agent-top"><span class="eyebrow">${esc(member.capability.replaceAll("_", " "))}</span>${statusTag(completed ? "verified" : cancelled ? "stopped" : task.status)}</div><div class="collab-agent-portrait">${agentCharacter(agent, mood, "large", `live-${task.id}-${agent.id}`)}</div><h3>${esc(agent.name)}</h3><p class="collab-activity">${esc(activity)}</p><div class="collab-progress"><div class="progress-wrap ${progressClass}"><div class="progress-bar" style="${agentDone ? "width:100%" : ""}"></div></div><small>${progressLabel}</small></div><div class="collab-latest"><span>Latest finding</span><p>${esc(latest)}</p></div><div class="collab-verified ${completed ? "is-verified" : ""}">${icon(completed ? "check" : "clock")}<span>${completed ? "Verified by TrustGuard" : cancelled ? "Not verified" : "Verification pending"}</span></div></article>`;
}

function renderCollaboration() {
  const task = currentTask();
  const options = tasks().map((item) => `<option value="${item.id}" ${task?.id === item.id ? "selected" : ""}>#${item.id} · ${esc(item.title)} (${esc(item.status)})</option>`).join("");
  const selector = `<select class="select task-select" id="collaboration-task" aria-label="Select investigation">${options || `<option value="">No investigations yet</option>`}</select>`;
  if (!task) return `${pageHeading("LIVE COLLABORATION", "Your team, working together.", "", `<button class="button button-primary" data-page="investigations">＋ Start investigation</button>`)}<div class="card">${emptyState("No investigation yet", "Start one to see live agent activity.")}</div>`;
  const msgs = (state.data.messages || []).filter((message) => message.task_id === task.id);
  const report = task.report || {};
  const assigned = task.team || [];
  const expectedAgents = [
    ["ThreatHunter", "log_analysis"],
    ["VulnScanner", "vulnerability_analysis"],
    ["TrustGuard", "validation"]
  ];
  const members = assigned.length ? assigned : expectedAgents.map(([name, capability]) => {
    const agent = (state.data.agents || []).find((item) => item.name === name);
    return agent ? { agent_id: agent.id, name, capability } : null;
  }).filter(Boolean);
  const progressClass = task.status === "running" ? "progress-active" : "";
  const progressLabel = task.status === "completed" ? "Investigation complete" : task.status === "running" ? "Team is working" : task.status === "queued" ? "Waiting to start" : "Investigation stopped";
  return `${pageHeading("LIVE COLLABORATION", "Your team, working together.", "", `<button class="button button-primary" data-page="investigations">＋ New investigation</button>`)}
    <section class="card collab-run">${cardHead(esc(task.title), `Investigation #${task.id}`, selector)}<div class="collab-progress-overall"><div class="progress-wrap ${progressClass}"><div class="progress-bar" style="${task.status === "completed" ? "width:100%" : ""}"></div></div><span>${progressLabel}${task.approval === "pending" ? " · Awaiting admin review" : ""}</span></div></section>
    <section class="collab-team-grid">${members.map((member) => agentProgressCard(member, task, msgs, report)).join("")}</section>
    ${task.status === "completed" && (report.findings || []).length ? `<section class="card collab-report">${cardHead("Verified findings", `${report.findings.length} finding${report.findings.length === 1 ? "" : "s"} checked by TrustGuard`)}<div class="card-body">${report.findings.map(findingCard).join("")}</div></section>` : ""}
    <details class="card technical-panel"><summary><strong>Technical details</strong><span>${msgs.length} signed message${msgs.length === 1 ? "" : "s"} · request evidence</span></summary><div class="technical-panel-body">${msgs.length ? msgs.map((message) => `<div class="message-row"><span class="message-icon">${icon("network")}</span><div class="message-copy"><strong>${esc(agentName(message.sender))} → ${esc(agentName(message.receiver))} · ${esc(message.type.replaceAll("_", " "))}</strong><small>${esc(JSON.stringify(message.payload))}</small></div><span class="activity-time">${timeAgo(message.timestamp)}</span></div>`).join("") : emptyState("No agent messages yet", "The signed message log will appear as the task runs.")}${report.request ? `<pre class="result-pre">${esc(JSON.stringify(report.request, null, 2))}</pre>` : ""}</div></details>`;
}

function findingCard(finding) {
  const severity = finding.severity || finding.assessment || "verified";
  const refs = [...(finding.citations || []), ...(finding.corroboration || [])];
  return `<article class="finding"><div class="finding-top"><strong>${esc(finding.ref)} · ${esc(finding.note)}</strong><span class="severity">${esc(severity)}</span></div><p>${finding.kind === "ip" ? "Suspicious network activity" : "System weakness"} · ${finding.evidence?.length || 0} evidence item(s) checked by TrustGuard.</p>${refs.length ? `<div class="source-list">${refs.map((source) => `<span class="tag">${esc(source.source)} · ${esc(source.chunk)}</span>`).join("")}</div>` : ""}</article>`;
}

function renderReports() {
  const list = tasksForReport();
  const selected = list.find((task) => task.id === Number(state.selectedTask)) || list[0];
  return `${pageHeading("SECURITY REPORTS", "Clear findings. Evidence you can check.", "Every report separates verified issues from rejected claims, and explains what to do next.", `<button class="button button-primary" data-page="investigations">＋ New investigation</button>`)}
    <div class="dashboard-grid reports-grid">
      <section class="card">${cardHead("Investigation reports", `${list.length} report${list.length === 1 ? "" : "s"}`)}<div class="card-body">${list.length ? list.map((task) => `<button class="quick-action" data-report="${task.id}" style="width:100%;margin-bottom:7px"><span>${icon("file")}</span><span><strong>${esc(task.title)}</strong><small>Report #${task.id} · ${task.report.findings.length} verified findings</small></span></button>`).join("") : emptyState("No reports to show", "Run an investigation to generate a report.")}</div></section>
      <section class="card">${selected ? reportContent(selected) : emptyState("Choose a report", "Completed investigations appear here.")}</section>
    </div>`;
}

function reportContent(task) {
  const report = task.report;
  const findings = report.findings || [];
  const agentNames = Object.keys(report.scores || {});
  const severity = findings.some((item) => item.severity === "critical") ? "Critical issues found" : findings.length ? "Issues found" : "No verified issues";
  const networkCount = findings.filter((item) => item.kind === "ip").length;
  const simpleSummary = findings.length
    ? `TrustGuard verified ${findings.length} issue${findings.length === 1 ? "" : "s"} in the built-in demo evidence, including ${networkCount} suspicious network signal${networkCount === 1 ? "" : "s"}.`
    : "TrustGuard did not confirm an issue against the built-in demo evidence.";
  return `${cardHead(`Investigation #${task.id}`, esc(task.title), statusTag(task.approval === "pending" ? "pending review" : task.status))}
    <div class="card-body">
      <div class="report-summary"><div><strong>Overall assessment</strong><p>${esc(simpleSummary)}</p><details style="margin-top:7px"><summary class="text-button" style="cursor:pointer">Agent summary</summary><p>${esc(report.summary?.text || simpleSummary)}</p></details></div><span class="severity">${severity}</span></div>
      <p style="margin:14px 0 4px;color:var(--muted);font-size:10px">Confidence: <strong style="color:#d5deed">${report.confidence ?? 0}%</strong> · Verified issues: <strong style="color:#d5deed">${findings.length}</strong> · Rejected claims: <strong style="color:#d5deed">${(report.contradictions || []).length}</strong></p>
      <h3 style="margin:18px 0 4px;font-size:11px">Verified findings</h3>
      ${findings.length ? findings.map(findingCard).join("") : emptyState("No issues passed verification", "The agents could not confirm any findings against evidence.")}
      ${(report.contradictions || []).length ? `<h3 style="margin:15px 0 4px;font-size:11px">Claims rejected by TrustGuard</h3>${report.contradictions.map((finding) => `<div class="finding"><div class="finding-top"><strong>${esc(finding.ref)} · ${esc(finding.note)}</strong><span class="status rejected">rejected</span></div><p>Evidence did not support this claim.</p></div>`).join("")}` : ""}
      <h3 style="margin:17px 0 8px;font-size:11px">Agent contributions</h3>
      <div class="capability-list">${agentNames.map((id) => `<span class="tag">${esc(agentName(id))} · ${Math.round(report.scores[id] * 100)}% verified</span>`).join("") || `<span class="field-hint">Agent scores are recorded when the report completes.</span>`}</div>
      <div class="notice" style="margin-top:14px">${icon("alert")}${esc(report.recommendation || "Review the evidence before taking action.")}. The recommendation requires human approval.</div>
      <details style="margin-top:13px"><summary class="text-button" style="cursor:pointer">Technical details for reviewers</summary><pre class="result-pre">${esc(JSON.stringify(report, null, 2))}</pre></details>
      ${task.approval === "pending" && state.role === "admin" ? `<div class="heading-actions" style="margin-top:14px"><button class="button button-primary button-small" data-decision="${task.id}:approved">Approve report</button><button class="button button-danger button-small" data-decision="${task.id}:rejected">Reject report</button></div>` : task.approval === "pending" ? `<p class="field-hint" style="margin-top:14px">This report is waiting for admin review.</p>` : ""}
    </div>`;
}

function renderTrust() {
  const agents = nonTestAgents().slice().sort((a, b) => b.reputation - a.reputation);
  const history = (state.data?.history || []).filter((item) => agents.some((agent) => agent.id === item.agent_id));
  const reviews = state.data?.reviews || [];
  return `${pageHeading("TRUST CENTRE", "Trust is earned through verified work.", "CyberShield checks who an agent is, reviews what it has done and updates its reputation using evidence.")}
    <section class="card" style="margin-bottom:14px">${cardHead("How agent trust works", "A score is not a promise. It is a record of verified performance.")}<div class="card-body"><div class="explain-steps">
      <div class="explain-step"><span class="step-index">01</span><strong>Verify agent identity</strong><p>Each agent has a registered digital key. Messages are checked against that identity.</p></div>
      <div class="explain-step"><span class="step-index">02</span><strong>Evaluate completed work</strong><p>TrustGuard checks findings against evidence and rejects unsupported claims.</p></div>
      <div class="explain-step"><span class="step-index">03</span><strong>Update reputation</strong><p>Verified task results and eligible reviews change an agent’s score. Agents cannot set their own score.</p></div>
    </div></div></section>
    <div class="dashboard-grid">
      <section class="card">${cardHead("Agent reputation", "Scores range from 0 to 100 and can change after verified work.")}<div class="card-body">${agents.length ? agents.map((agent) => `<div class="table-row trust-agent-row"><div class="trust-agent-name">${agentCharacter(agent, "idle", "tiny", `trust-${agent.id}`)}<span><strong>${esc(agent.name)}</strong><small>${esc(agent.owner)}</small></span></div><div class="trust-score">${Number(agent.reputation).toFixed(0)} / 100</div><div>${statusTag(agentStatus(agent))}</div><button class="text-button" data-profile="${esc(agent.id)}">Profile ↗</button></div>`).join("") : emptyState("No agents found", "The trust directory is empty.")}</div></section>
      <section class="card">${cardHead("Why scores change", "Only backend verification can change reputation.")}<div class="card-body">${history.length ? history.slice(0, 12).map((entry) => `<div class="activity-item"><span class="activity-marker" style="--marker:${entry.delta >= 0 ? "var(--green)" : "var(--red)"}"></span><div class="activity-text"><strong>${esc(agentName(entry.agent_id))}</strong> · ${entry.delta > 0 ? "+" : ""}${entry.delta}<br>${esc(entry.reason)}</div><span class="trust-inline">${entry.score}</span></div>`).join("") : emptyState("No score changes yet", "Verified task results and reviews will be recorded here.")}</div></section>
    </div>
    <section class="card" style="margin-top:14px">${cardHead("Verified reviews", `${reviews.length} review${reviews.length === 1 ? "" : "s"} · reviewers must have taken part in the task`)}<div class="card-body">${reviews.length ? reviews.slice(0, 12).map((review) => `<div class="table-row"><div><strong>${esc(agentName(review.reviewer))}</strong><div class="field-hint">Task #${review.task_id}</div></div><div>Reviewed ${esc(agentName(review.reviewee))}</div><div>${review.positive ? `<span class="status">Positive</span>` : `<span class="status rejected">Needs work</span>`}</div><span></span></div>`).join("") : emptyState("No reviews yet", "Reviews are created only after completed work.")}</div></section>`;
}

function renderKnowledge() {
  const documents = state.data?.docs || [];
  const trusted = documents.filter((document) => document.status === "trusted");
  const visibleDocuments = state.role === "admin" ? documents : trusted;
  const retrievals = state.data?.retrievals || [];
  const results = state.knowledgeResults;
  return `${pageHeading("KNOWLEDGE CENTRE", "Cyber intelligence, ready when you are.", "Search trusted sources and see the passages used by your AI team.")}
    <div class="knowledge-layout">
      <section class="card knowledge-search-card">
        <form class="knowledge-search" id="knowledge-search-form"><label class="field-group"><span class="field-label">Search the knowledge base</span><input class="field" id="knowledge-query" name="query" value="${esc(state.knowledgeQuery)}" maxlength="300" placeholder="Try: brute force login activity" required></label><button class="button button-primary" type="submit" ${state.pending ? "disabled" : ""}>${icon("search")} Search</button></form>
        <div class="knowledge-results">${state.knowledgeSearched ? results.length ? results.map((result) => `<article class="knowledge-result"><div class="knowledge-result-head"><strong>${esc(result.source)}</strong><span>${Math.round(Number(result.similarity) * 100)}% match</span></div><p>${esc(result.passage)}</p><small>${esc(result.chunk)} · ${esc(result.origin)}</small></article>`).join("") : emptyState("No trusted passage matched", "Try a different phrase or keyword.") : emptyState("Search trusted cybersecurity sources", "Retrieved passages will appear here with their source.")}</div>
      </section>
      <aside class="knowledge-aside">
        <section class="card">${cardHead("Trusted documents", `${trusted.length} indexed source${trusted.length === 1 ? "" : "s"}`)}<div class="card-body">${visibleDocuments.length ? visibleDocuments.slice(0, 8).map((document) => `<div class="document-row"><div><strong>${esc(document.name)}</strong><small>${esc(document.category)} · ${esc(document.origin)}</small></div>${statusTag(document.status)}${state.role === "admin" && document.status === "pending" ? `<div class="control-buttons"><button class="text-button" data-doc-action="${document.id}:approve">Approve</button><button class="text-button" data-doc-action="${document.id}:reject">Reject</button></div>` : ""}</div>`).join("") : emptyState("No trusted documents yet", "Approved sources will appear here.")}</div></section>
        ${state.role === "admin" ? `<details class="card knowledge-upload"><summary class="knowledge-upload-summary"><strong>Add a document</strong><small>Admin upload · reviewed before indexing</small></summary><form class="card-body knowledge-upload-form" id="knowledge-upload-form"><label class="field-group"><span class="field-label">Document name</span><input class="field" name="name" maxlength="80" required></label><label class="field-group"><span class="field-label">Category</span><select class="select" name="category"><option value="threat">Threat intelligence</option><option value="vulnerability">Vulnerabilities</option></select></label><label class="field-group"><span class="field-label">Document text</span><textarea class="textarea" name="text" minlength="20" maxlength="200000" required placeholder="Paste trusted cybersecurity guidance..."></textarea></label><button class="button button-primary" type="submit">Add for review</button></form></details>` : ""}
        <section class="card">${cardHead("Agent retrieval history", "Recent backend searches by agents.")}<div class="card-body">${retrievals.length ? retrievals.slice(0, 6).map((item) => `<div class="retrieval-row"><strong>${esc(agentName(item.agent))}</strong><span>Investigation #${item.task_id}</span><small>${esc(item.query)}</small></div>`).join("") : emptyState("No agent searches yet", "Agent source lookups appear here during investigations.")}</div></section>
      </aside>
    </div>`;
}

async function searchKnowledge(query) {
  state.knowledgeQuery = query.trim();
  if (!state.knowledgeQuery) { toast("Enter a search term.", "error"); return; }
  try {
    state.knowledgeResults = await request(`search?q=${encodeURIComponent(state.knowledgeQuery)}`);
    state.knowledgeSearched = true;
    render();
  } catch (error) {
    toast(error.message, "error");
  }
}

async function reviewKnowledgeDocument(id, action) {
  try {
    await request(`docs/${id}/${action}`, { method: "POST", body: "{}" });
    toast(`Document ${action === "approve" ? "approved and indexed" : "rejected"}.`);
    await refresh({ quiet: true });
  } catch (error) {
    toast(error.message, "error");
  }
}

async function uploadKnowledgeDocument(formData) {
  try {
    const result = await request("docs", { method: "POST", body: JSON.stringify(Object.fromEntries(formData.entries())) });
    toast(result.status === "quarantined" ? "Document quarantined for safety review." : "Document added for admin review.");
    await refresh({ quiet: true });
  } catch (error) {
    toast(error.message, "error");
  }
}

const attacks = [
  ["impersonation", "Identity Protection", "A fake agent tries to use another agent’s identity. CyberShield checks its digital signature.", "shield"],
  ["fake_reviews", "Review Protection", "Fake accounts try to inflate an agent’s reputation. CyberShield checks who took part in the work.", "users"],
  ["bad_work", "Work Verification", "An agent submits an incorrect finding. TrustGuard checks it against the available evidence.", "alert"]
];

function renderSimulator() {
  return `${pageHeading("ATTACK SIMULATOR", "Test the safeguards.", "Run a scenario and review the real backend result.")}
    <div class="notice" style="margin-bottom:15px">${icon("alert")}Each simulation changes the local demo network’s audit history and may add test agents. Results are real backend output, not a preview.</div>
    <div class="simulation-grid">${attacks.map(([id, title, description, symbol]) => `<article class="card simulation-card"><span class="simulation-icon">${icon(symbol)}</span><h3>${title}</h3><p>${description}</p><button class="button button-primary button-small" data-attack="${id}" ${state.pending || state.data?.stopped ? "disabled" : ""}>${icon("flask")} Run simulation</button></article>`).join("")}</div>
    ${state.attackResult ? renderAttackResult(state.attackResult) : `<section class="card" style="margin-top:14px">${cardHead("Simulation results", "Run a scenario to see the checks and event log.")}${emptyState("Ready to test", "Choose one of the three attack scenarios above.")}</section>`}`;
}

function renderAttackResult(result) {
  const behaviour = Object.entries(result.behaviour || {});
  return `<section class="simulation-result">${cardHead(`${esc(result.attack.replaceAll("_", " "))} · ${result.succeeded ? "Detected" : "Check result"}`, `Backend result · ${result.log?.length || 0} audit events recorded`, `<span class="status ${result.succeeded ? "rejected" : ""}">${result.succeeded ? "Unexpected pass" : "Safeguards held"}</span>`)}
    <div class="card-body"><div class="result-line"><span>How the system checked</span><strong>${esc(result.detection)}</strong></div>
      ${behaviour.map(([name, status]) => `<div class="result-line"><span>${esc(name)}</span><strong>${esc(status)}</strong></div>`).join("")}
      <div class="result-line"><span>Reputation change</span><strong>${esc(result.reputation.agent)} · ${result.reputation.before} → ${result.reputation.after}</strong></div>
      <details style="margin-top:13px"><summary class="text-button" style="cursor:pointer">View actual event log</summary><pre class="result-pre">${esc(JSON.stringify(result.log, null, 2))}</pre></details>
    </div></section>`;
}

async function runAttack(kind) {
  if (!window.confirm("Run this attack simulation against the local demo network? It will write audit events and may change test-agent scores.")) return;
  state.pending = true;
  render();
  try {
    state.attackResult = await request(`attacks/${kind}`, { method: "POST", body: "{}" });
    toast("Simulation complete. Results are from the backend.");
    await refresh({ quiet: true });
  } catch (error) {
    toast(error.message, "error");
  } finally {
    state.pending = false;
    render();
  }
}

function renderControl() {
  const agents = nonTestAgents();
  const stopped = Boolean(state.data?.stopped);
  const isAdminAccount = state.role === "admin";
  const pendingTasks = tasks().filter((task) => task.approval === "pending");
  const activeTasks = tasks().filter((task) => ["queued", "running"].includes(task.status));
  const heading = isAdminAccount
    ? pageHeading("SETTINGS & CONTROL", "You stay in control.", "See which agents are available, review work and pause the network whenever you need to.", `<button class="button ${stopped ? "button-primary" : "button-danger"}" data-stop="${stopped ? "0" : "1"}">${stopped ? "Resume all agents" : "Emergency stop"}</button>`)
    : pageHeading("SETTINGS & CONTROL", "Network status.", "Track agent availability and view reports. Agent controls and report approvals are limited to the admin.");
  return `${heading}
    <div class="stat-grid" style="grid-template-columns:repeat(3,minmax(0,1fr))">
      ${statCard("Active agents", agents.filter((agent) => agent.status === "active" && agent.online).length, "Ready to receive work", "users", "#48d4c8")}
      ${statCard("Running investigations", activeTasks.length, "Queued or in progress", "activity", "#76a0ff")}
      ${statCard("Reports awaiting review", pendingTasks.length, "Human approval required", "clock", "#f0b768")}
    </div>
    ${stopped ? `<div class="notice" style="margin-bottom:14px">${icon("alert")}Emergency stop is active. New tasks and simulations are blocked until an admin resumes the network.</div>` : ""}
    <div class="control-grid">
      <section class="card">${cardHead(isAdminAccount ? "Agent access" : "Agent status", isAdminAccount ? "Pause an agent to take it out of new work, or suspend it until an admin reactivates it." : "Current availability and capabilities for each agent.")}<div class="card-body">${agents.map((agent) => `<div class="control-agent"><div class="control-agent-identity">${agentCharacter(agent, "idle", "tiny", `control-${agent.id}`)}<span><strong>${esc(agent.name)}</strong><small>${esc(agent.owner)} · ${esc(agentStatus(agent))}</small></span></div><div class="capability-list">${(agent.permissions || []).map((permission) => `<span class="tag">${esc(permission)}</span>`).join("")}</div>${statusTag(agentStatus(agent))}${isAdminAccount ? `<div class="control-buttons">${agent.status === "suspended" ? `<button class="button button-small" data-moderate="${esc(agent.id)}:reactivate">Reactivate</button>` : agent.online ? `<button class="button button-small" data-moderate="${esc(agent.id)}:pause">Pause</button><button class="button button-danger button-small" data-moderate="${esc(agent.id)}:suspend">Suspend</button>` : `<button class="button button-small" data-moderate="${esc(agent.id)}:resume">Resume</button><button class="button button-danger button-small" data-moderate="${esc(agent.id)}:suspend">Suspend</button>`}</div>` : ""}</div>`).join("") || emptyState("No agents registered", "Agent status will appear here.")}</div></section>
      <section class="card">${cardHead(isAdminAccount ? "Reports to review" : "Reports awaiting admin review", isAdminAccount ? "Approve or reject a completed report to record its verified findings." : "You can read completed reports; approvals are handled by the admin.")}<div class="card-body">${pendingTasks.length ? pendingTasks.map((task) => `<div class="finding"><div class="finding-top"><strong>${esc(task.title)}</strong>${statusTag("pending")}</div><p>Investigation #${task.id} · ${task.report.findings?.length || 0} verified findings</p><div class="control-buttons">${isAdminAccount ? `<button class="button button-primary button-small" data-decision="${task.id}:approved">Approve</button><button class="button button-danger button-small" data-decision="${task.id}:rejected">Reject</button>` : ""}<button class="text-button" data-task="${task.id}" data-page="reports">Read report ↗</button></div></div>`).join("") : emptyState("Nothing needs approval", "Completed reports will appear here.")}</div></section>
    </div>
    <section class="card" style="margin-top:14px">${cardHead("Network event log", "Recent actions are recorded in the backend audit trail.")}<div class="card-body">${activityList(auditRows(), 12)}</div></section>`;
}

function render() {
  if (!state.token) {
    document.body.classList.add("auth-mode");
    $("navigation").innerHTML = "";
    $("main-content").innerHTML = renderAuthPage(state.authMode);
    $("modal-root").innerHTML = "";
    return;
  }
  document.body.classList.remove("auth-mode");
  const page = NAV.some(([id]) => id === state.page) ? state.page : "overview";
  state.page = page;
  $("page-crumb").textContent = titleFor(page);
  $("navigation").innerHTML = NAV.map(([id, label, symbol]) => `<button class="nav-item ${id === page ? "active" : ""}" data-page="${id}" title="${label}">${icon(symbol)}<span class="nav-label">${label}</span></button>`).join("");
  const signedIn = Boolean(state.token);
  const displayName = state.username || "admin";
  $("user-name").textContent = signedIn ? displayName : "Guest workspace";
  $("user-role").textContent = state.role === "admin" ? "Administrator" : signedIn ? "Member account" : "Sign in to take action";
  $("top-profile-name").textContent = signedIn ? state.role === "admin" ? "Admin" : displayName : "Guest";
  document.querySelectorAll(".user-avatar").forEach((avatar) => { avatar.textContent = signedIn ? displayName[0].toUpperCase() : "A"; });
  document.body.classList.toggle("sidebar-collapsed", state.sidebarCollapsed);
  let content;
  if (state.loading && !state.data) content = `${pageHeading("CYBERSHIELD", "Meet your AI security team.", "Loading your network…")}<div class="stat-grid">${Array.from({ length: 3 }, () => `<div class="skeleton"></div>`).join("")}</div>`;
  else if (!state.data) content = `${pageHeading("NETWORK STATUS", "CyberShield is not connected.", "Check that the backend is running, then try again.")}<button class="button button-primary" data-refresh>Try again</button>`;
  else {
    const views = { overview: renderOverview, agents: renderAgents, discover: renderDiscover, investigations: renderInvestigations, collaboration: renderCollaboration, reports: renderReports, trust: renderTrust, simulator: renderSimulator, knowledge: renderKnowledge, control: renderControl };
    content = views[page]();
  }
  $("main-content").innerHTML = content;
}

function renderAuthPage(mode = "login") {
  const signup = mode === "signup";
  const characters = [
    { name: "ThreatHunter", capability: "log_analysis" },
    { name: "VulnScanner", capability: "vulnerability_analysis" },
    { name: "TrustGuard", capability: "validation" }
  ];
  return `<section class="auth-screen">
    <div class="auth-story">
      <a class="brand auth-brand" href="#overview" aria-label="CyberShield">
        <span class="brand-mark">${icon("shield")}</span><span class="brand-copy"><strong>CYBER<span>SHIELD</span></strong><small>AI SECURITY NETWORK</small></span>
      </a>
      <div class="auth-story-copy"><span class="eyebrow">SECURITY, WITH A HUMAN TOUCH</span><h1>Your AI team is ready.</h1><p>Three specialists investigate together. TrustGuard checks every finding before it reaches you.</p></div>
      <div class="auth-team">${characters.map((agent) => `<div class="auth-character"><div class="auth-character-art">${agentCharacter({ name: agent.name, capabilities: [agent.capability] }, "idle", "medium", `auth-${agent.name}`)}</div><strong>${agent.name}</strong><small>${AGENT_LINES[agent.name]}</small></div>`).join("")}</div>
    </div>
    <div class="auth-side"><section class="auth-panel" aria-labelledby="auth-heading">
      <p class="eyebrow">CYBERSHIELD WORKSPACE</p><h2 id="auth-heading">${signup ? "Create your account." : "Welcome back."}</h2><p class="auth-subtitle">${signup ? "Join the team and start an investigation." : "Sign in to continue to your security team."}</p>
      <div class="auth-tabs" role="tablist" aria-label="Account access"><button class="auth-tab ${signup ? "" : "active"}" data-auth-mode="login" role="tab" aria-selected="${!signup}">Log in</button><button class="auth-tab ${signup ? "active" : ""}" data-auth-mode="signup" role="tab" aria-selected="${signup}">Sign up</button></div>
      ${signup ? `<p class="auth-note">New accounts get full admin access to this demo, including agent controls and report approvals. Only use open signup on a trusted network.</p>` : `<p class="demo-note"><strong>Hackathon demo</strong><span>Use the admin credentials configured for this deployment, or sign up for full admin access.</span></p>`}
      <form id="${signup ? "signup-form" : "login-form"}" class="auth-form"><label class="field-group"><span class="field-label">Username</span><input class="field" name="username" ${signup ? 'minlength="3" maxlength="32" pattern="[A-Za-z0-9_.\\-]+"' : 'value="admin"'} autocomplete="username" required></label>
        <label class="field-group"><span class="field-label">Password</span><input class="field" type="password" name="password" ${signup ? 'minlength="8" maxlength="128" autocomplete="new-password"' : 'maxlength="128" autocomplete="current-password"'} required>${signup ? `<span class="field-hint">Use at least 8 characters.</span>` : ""}</label>
        ${signup ? `<label class="field-group"><span class="field-label">Confirm password</span><input class="field" type="password" name="confirmPassword" minlength="8" maxlength="128" autocomplete="new-password" required></label>` : ""}
        <button class="button button-primary auth-submit" type="submit">${signup ? "Create admin account" : "Log in"}</button>
      </form>
      <p class="auth-footnote">Your session stays active as you move between pages.</p>
    </section></div>
  </section>`;
}

function showAuthForm(mode = "login") {
  state.authMode = mode;
  render();
}

function showProfile() {
  if (!state.token) {
    showAuthForm("login");
    return;
  }
  const roleLabel = state.role === "admin" ? "Administrator" : "Member account";
  $("modal-root").innerHTML = `<div class="modal-backdrop" data-dismiss><section class="modal account-modal" role="dialog" aria-modal="true" aria-labelledby="account-heading"><div class="modal-head"><div><p class="eyebrow">YOUR PROFILE</p><h2 id="account-heading">${esc(state.username || "admin")}</h2></div><button class="modal-close" data-dismiss aria-label="Close">×</button></div><div class="account-summary"><span class="user-avatar">${esc((state.username || "A")[0].toUpperCase())}</span><div><strong>${esc(roleLabel)}</strong><small>${state.role === "admin" ? "Full network controls" : "Start investigations and simulations; admin controls remain restricted."}</small></div></div><button class="button account-signout" id="signout-button">Sign out</button></section></div>`;
}

function saveSession(result) {
  state.token = result.token;
  state.username = result.username;
  state.role = result.role;
  state.sessionValidated = true;
  sessionStorage.setItem("cybershield-token", state.token);
  sessionStorage.setItem("cybershield-username", state.username);
  sessionStorage.setItem("cybershield-role", state.role);
}

function clearSession() {
  state.token = "";
  state.username = "";
  state.role = "";
  state.sessionValidated = false;
  sessionStorage.removeItem("cybershield-token");
  sessionStorage.removeItem("cybershield-username");
  sessionStorage.removeItem("cybershield-role");
}

function expireSession() {
  clearSession();
  state.data = null;
  state.loading = false;
  state.authMode = "login";
  history.replaceState(null, "", "#overview");
  render();
}

async function login(formData) {
  try {
    const result = await request("login", { method: "POST", body: JSON.stringify(Object.fromEntries(formData.entries())) });
    saveSession(result);
    state.page = "overview";
    state.data = null;
    state.loading = true;
    history.replaceState(null, "", "#overview");
    toast(result.role === "admin" ? "Signed in as admin." : "Signed in with member access.");
    render();
    await refresh({ quiet: true });
  } catch (error) {
    toast(error.message, "error");
  }
}

async function signup(formData) {
  const values = Object.fromEntries(formData.entries());
  if (values.password !== values.confirmPassword) {
    toast("Passwords do not match.", "error");
    return;
  }
  delete values.confirmPassword;
  try {
    const result = await request("signup", { method: "POST", body: JSON.stringify(values) });
    saveSession(result);
    state.page = "overview";
    state.data = null;
    state.loading = true;
    history.replaceState(null, "", "#overview");
    toast("Admin account created. Full demo controls are now available.");
    render();
    await refresh({ quiet: true });
  } catch (error) {
    toast(error.message, "error");
  }
}

function signOut() {
  clearSession();
  state.data = null;
  state.loading = false;
  state.page = "overview";
  history.replaceState(null, "", "#overview");
  $("modal-root").innerHTML = "";
  render();
  toast("You are signed out.");
}

async function openProfile(id) {
  try {
    const agent = await request(`agents/${encodeURIComponent(id)}`);
    const history = agent.history || [];
    const completed = (agent.tasks || []).filter((task) => task.status === "completed").length;
    const stopped = (agent.tasks || []).filter((task) => task.status === "cancelled").length;
    $("modal-root").innerHTML = `<div class="modal-backdrop" data-dismiss><section class="modal" role="dialog" aria-modal="true" aria-labelledby="profile-heading"><div class="modal-head"><div><p class="eyebrow">VERIFIED AGENT PROFILE</p><h2 id="profile-heading">Agent details</h2></div><button class="modal-close" data-dismiss aria-label="Close">×</button></div>
      <div class="profile-banner">${agentCharacter(agent, agent.online ? "idle" : "thinking", "large", `profile-${agent.id}`)}<div class="profile-banner-copy"><h3>${esc(agent.name)}</h3><p>${esc(agentLine(agent))}</p><small>${esc(agent.description || "")}</small></div>${statusTag(agentStatus(agent))}</div>
      <div class="profile-stats"><div class="profile-stat"><small>Trust score</small><strong>${Number(agent.reputation).toFixed(0)} / 100</strong></div><div class="profile-stat"><small>Completed tasks</small><strong>${completed}</strong></div><div class="profile-stat"><small>Stopped tasks</small><strong>${stopped}</strong></div><div class="profile-stat"><small>Availability</small><strong>${agent.online ? "Online" : "Paused"}</strong></div></div>
      <p class="field-label">Agent ID</p><p class="field-hint">${esc(agent.id)}</p><p class="field-label" style="margin-top:12px">Owner</p><p class="field-hint">${esc(agent.owner)}</p>
      <p class="field-label" style="margin-top:12px">Skills</p><div class="capability-list">${(agent.capabilities || []).map((cap) => `<span class="tag">${esc(cap.replaceAll("_", " "))}</span>`).join("")}</div>
      <p class="field-label" style="margin-top:12px">Permissions</p><div class="capability-list">${(agent.permissions || []).map((permission) => `<span class="tag">${esc(permission)}</span>`).join("")}</div>
      <p class="field-label" style="margin-top:12px">Reputation history</p>${history.length ? history.slice(0, 5).map((entry) => `<div class="result-line"><span>${esc(entry.reason)}</span><strong>${entry.delta > 0 ? "+" : ""}${entry.delta} · ${entry.score}</strong></div>`).join("") : `<p class="field-hint">No verified score changes yet.</p>`}
    </section></div>`;
  } catch (error) { toast(error.message, "error"); }
}

async function postAdmin(path, successMessage) {
  try {
    await request(path, { method: "POST", body: "{}" });
    toast(successMessage);
    await refresh({ quiet: true });
  } catch (error) { toast(error.message, "error"); }
}

function bindEvents() {
  document.addEventListener("click", async (event) => {
    const target = event.target.closest("button, [data-dismiss]");
    if (!target) return;
    if (target.matches("[data-dismiss]")) {
      if (target === event.target || target.matches("button")) $("modal-root").innerHTML = "";
      return;
    }
    if (target.dataset.page) {
      if (target.dataset.task) state.selectedTask = Number(target.dataset.task);
      setPage(target.dataset.page);
      return;
    }
    if (target.dataset.authMode) { showAuthForm(target.dataset.authMode); return; }
    if (target.id === "signout-button") { signOut(); return; }
    if (target.dataset.profile) { await openProfile(target.dataset.profile); return; }
    if (target.dataset.capability) { await findAgents(target.dataset.capability); return; }
    if (target.dataset.collaborate) {
      const title = `Collaboration request: ${target.dataset.collaborate.replaceAll("_", " ")}`;
      state.pending = true;
      try {
        const result = await request("tasks", { method: "POST", body: JSON.stringify({ title }) });
        state.selectedTask = result.task_id;
        toast(`Collaboration started as investigation #${result.task_id}.`);
        setPage("collaboration");
        await refresh({ quiet: true });
      } catch (error) { toast(error.message, "error"); }
      finally { state.pending = false; }
      return;
    }
    if (target.dataset.report) { state.selectedTask = Number(target.dataset.report); render(); return; }
    if (target.dataset.task) { state.selectedTask = Number(target.dataset.task); if (target.dataset.page) setPage(target.dataset.page); else render(); return; }
    if (target.dataset.docAction) {
      const [id, action] = target.dataset.docAction.split(":");
      await reviewKnowledgeDocument(id, action);
      return;
    }
    if (target.dataset.decision) {
      const [id, decision] = target.dataset.decision.split(":");
      if (!window.confirm(`${decision === "approved" ? "Approve" : "Reject"} this report?`)) return;
      await postAdmin(`admin/tasks/${id}/${decision}`, `Report ${decision}.`);
      return;
    }
    if (target.dataset.moderate) {
      const [id, action] = target.dataset.moderate.split(":");
      if (!window.confirm(`${action === "suspend" ? "Suspend" : "Resume"} this agent?`)) return;
      await postAdmin(`admin/agents/${encodeURIComponent(id)}/${action}`, `Agent ${action === "suspend" ? "suspended" : "resumed"}.`);
      return;
    }
    if (target.dataset.stop !== undefined) {
      const stop = target.dataset.stop === "1";
      if (!window.confirm(stop ? "Emergency stop will cancel queued and running tasks. Continue?" : "Resume the agent network?")) return;
      await postAdmin(`admin/stop/${stop ? 1 : 0}`, stop ? "Emergency stop is active." : "Agent network resumed.");
      return;
    }
    if (target.dataset.attack) { await runAttack(target.dataset.attack); return; }
    if (target.id === "login-button") { showProfile(); return; }
    if (target.id === "top-login-button") { showProfile(); return; }
    if (target.id === "collapse-button") {
      state.sidebarCollapsed = !state.sidebarCollapsed;
      localStorage.setItem("cybershield-sidebar", state.sidebarCollapsed ? "1" : "0");
      document.body.classList.toggle("sidebar-collapsed", state.sidebarCollapsed);
      return;
    }
    if (target.id === "mobile-menu") { $("sidebar").classList.toggle("mobile-open"); return; }
    if (target.id === "notifications-button") { $("notification-popover").classList.toggle("hidden"); return; }
    if (target.hasAttribute("data-refresh")) { await refresh(); return; }
  });
  document.addEventListener("input", (event) => {
    if (event.target.matches("[data-filter]")) {
      state.filter = event.target.value;
      const position = event.target.selectionStart;
      render();
      const replacement = document.querySelector("[data-filter]");
      replacement?.focus();
      replacement?.setSelectionRange(position, position);
    }
    if (event.target.id === "discover-query") state.filter = event.target.value;
  });
  document.addEventListener("change", (event) => {
    if (event.target.id === "scenario-select") {
      const scenario = event.target.value;
      const form = $("investigation-form");
      if (scenario && form) {
        form.elements.title.value = scenario;
        form.elements.scenario.value = scenario;
        form.elements.network_log.value = scenarios[scenario] || "";
      }
    }
    if (event.target.id === "collaboration-task") { state.selectedTask = Number(event.target.value); render(); }
  });
  document.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (event.target.id === "investigation-form") await startInvestigation(new FormData(event.target));
    if (event.target.id === "login-form") await login(new FormData(event.target));
    if (event.target.id === "signup-form") await signup(new FormData(event.target));
    if (event.target.id === "knowledge-search-form") { await searchKnowledge($("knowledge-query").value); return; }
    if (event.target.id === "knowledge-upload-form") { await uploadKnowledgeDocument(new FormData(event.target)); return; }
    if (event.target.id === "discover-form") {
      const typed = $("discover-query").value.trim().toLowerCase();
      const selectValue = $("discover-capability").value;
      const aliases = { traffic: "log_analysis", network: "log_analysis", suspicious: "log_analysis", login: "log_analysis", vulnerability: "vulnerability_analysis", weakness: "vulnerability_analysis", verify: "validation", trust: "validation" };
      const inferred = Object.entries(aliases).find(([word]) => typed.includes(word))?.[1];
      const cap = selectValue || inferred;
      if (!cap) { toast("Choose a skill, or describe network traffic, vulnerabilities or verification.", "error"); return; }
      $("discover-capability").value = cap;
      await findAgents(cap);
    }
  });
  window.addEventListener("hashchange", () => {
    const page = location.hash.slice(1);
    if (NAV.some(([id]) => id === page) && state.page !== page) setPage(page, false);
  });
  $("notifications-button").addEventListener("click", () => {
    const rows = auditRows().slice(0, 5);
    $("notification-popover").innerHTML = `<h3>Recent activity</h3>${rows.length ? rows.map((row) => `<div class="notification-row">${esc(row.kind.replaceAll("_", " "))}: ${esc(row.detail)}<small>${timeAgo(row.ts)}</small></div>`).join("") : `<div class="notification-row">No recent activity.</div>`}`;
  });
  document.addEventListener("click", (event) => {
    if (!event.target.closest("#notifications-button,.notification-popover")) $("notification-popover").classList.add("hidden");
  });
}

state.page = NAV.some(([id]) => id === location.hash.slice(1)) ? location.hash.slice(1) : "overview";
bindEvents();
render();
refresh();
window.setInterval(() => { if (state.token) refresh({ quiet: true }); }, 1500);
