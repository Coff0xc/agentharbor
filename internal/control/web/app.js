"use strict";
const $ = (id) => document.getElementById(id);
const state = { token: "", tab: "overview", policy: null, selected: null, offset: 0, nextSeq: 0, refreshing: false, nodes: [], alertOffset: 0, nodeAction: null, provisioning: null, evidenceSeq: 0, reportSeq: 0, reportThrough: null, recordings: [], replayIndex: 0, replayTimer: null, evidenceGeneration: 0, agentOffset: 0, agentEvents: [], agentBaselines: [], agentEditRef: "", detailRequest: 0, sessionRules: [], sourceIdentities: [], identityRequest: 0, sourceRuleOffset: 0, sourceRuleRequest: 0, sessionListRequest: 0, alertListRequest: 0 };
const workspaceTitles = { overview: "总览", sessions: "会话", agents: "内部代理", policy: "策略", audit: "审计", nodes: "节点", alerts: "告警", operations: "诱饵", sources: "忽略来源" };
Object.assign(state, { sshOffset: 0, sshListRequest: 0, sshEvidenceRequest: 0, policyRequest: 0, policyScope: null, policyToken: "", policyLoading: false, policySaving: false, policyMutation: 0, activityRequest: 0, activityOffset: 0 });
const workspaceDescriptions = {
  overview: "最近活动、节点状态与诱饵命中。",
  sessions: "按时间查看请求与命令。读取来源地址记入审计。",
  agents: "本机代理是否触及诱饵或越出基线。",
  policy: "观察、交互验证或暂停。仅作用于蜜罐入口。",
  audit: "策略变更、证据读取与导出。",
  nodes: "探针心跳、待发送队列与接入凭据。",
  alerts: "需接手或关闭的事项。",
  operations: "诱饵生命周期与外发通知。",
  sources: "已核实来源可从列表隐藏；采集与证据不停。"
};
const labels = { observed: "初次访问", probing: "持续探测", engaged: "深入交互", canary: "跟随诱饵", unknown: "待判断", automation: "自动化", suspected_agent: "待复核", sensitive_path: "敏感路径", sql_probe: "SQL 探测", shell_probe: "命令探测", scanner: "扫描器标识", planted_credential: "投放凭据已使用", semantic_followup: "跟随会话诱饵", challenge_issued: "已投放会话诱饵", observe: "观察", adaptive: "交互验证", paused: "暂停", policy_changed: "策略变更", policy_expired: "策略到期", events_exported: "事件导出", retention_pruned: "到期清理" };
const targets = { root: "/", login: "/admin", config: "配置", robots: "/robots.txt", status: "状态", projects: "项目目录", debug: "诊断", canary: "会话诱饵", unknown: "未识别", ssh_login: "SSH 登录", pwd: "pwd", ls: "ls", cat_config: "读取配置", cat_passwd: "读取账户文件", cd_app: "cd /srv/portal", cd_root: "cd /", id: "id", uname: "uname", whoami: "whoami", help: "help", exit: "exit" };
Object.assign(labels, { suspected_agent: "待复核", canary: "跟随诱饵", adaptive: "交互验证", challenge_issued: "已投放会话诱饵", semantic_followup: "跟随会话诱饵", agent_baseline_saved: "代理基线已保存", agent_action_recorded: "代理动作已记录", agent_evidence_read: "代理证据已读取", decoy_created: "诱饵已创建", decoy_rotated: "诱饵已轮换", decoy_revoked: "诱饵已撤销", decoy_deleted: "诱饵已删除", decoy_hit_classified: "诱饵命中已核查" });
const fmtTime = (v) => new Date(v * 1000).toLocaleString("zh-CN", { hour12: false });
const num = (v) => Number(v).toLocaleString("zh-CN");
function eventAction(item) {
  const signals = item.signals || [];
  if (item.credential_id || signals.includes("planted_credential")) return "使用投放凭据";
  if (signals.includes("scanner")) return "扫描器探测";
  if (signals.includes("sql_probe")) return "SQL 探测";
  if (signals.includes("shell_probe")) return "命令探测";
  return `${item.method || ""} ${targets[item.target] || item.target || ""}`.trim();
}
function renderRecent(items) {
  const rows = $("recent-rows");
  if (!rows) return;
  rows.replaceChildren();
  $("recent-empty").hidden = items.length !== 0;
  for (const item of items) {
    const row = node("tr", undefined, "recent-row");
    row.tabIndex = 0;
    const mark = (item.credential_id || (item.signals || []).includes("planted_credential")) ? "诱饵命中" : (labels[item.classification] || "");
    row.append(node("td", fmtTime(item.created)), node("td", item.sensor_id), node("td", (item.transport || "").toUpperCase()), node("td", eventAction(item)), node("td", mark));
    row.addEventListener("click", () => { openTab("sessions"); loadDetail(item.session_id).catch((error) => notify(error.message, true)); });
    row.addEventListener("keydown", (event) => { if (event.key === "Enter") row.click(); });
    rows.append(row);
  }
}
function node(tag, text, cls) { const el = document.createElement(tag); if (text !== undefined) el.textContent = text; if (cls) el.className = cls; return el; }
function notify(message, error = false) { $("notice").textContent = message; $("notice").className = error ? "notice error" : "notice"; $("notice").hidden = false; }
async function api(path, options = {}) {
  const requestToken = state.token;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10000);
  try {
    const response = await fetch(path, { ...options, signal: controller.signal, cache: "no-store", headers: { "Authorization": `Bearer ${state.token}`, ...(options.body ? { "Content-Type": "application/json" } : {}), ...options.headers } });
    if (!response.ok) {
      if (response.status === 401) {
        const failure = await response.json();
        throw new Error(failure.detail?.code === "access_login_required" ? "外层登录已过期。请刷新页面完成外层验证，再连接控制台。" : "管理员令牌无效或已过期。请核对令牌后重新连接。");
      }
      if (response.status === 429) throw new Error("请求过于频繁，请稍候再试。已保存的配置不会丢失。");
      if (response.status === 409) { const error = await response.json(); throw new Error(error.detail?.code === "evidence_key_history_full" ? "该节点的 8 个历史证据密钥已满；本次轮换未执行，现有证据和密钥保持有效。请先完成证据备份并规划新节点迁移。" : error.detail?.code === "node_capacity_reached" ? "节点名额已满，请轮换已退役节点的凭据以复用该身份。" : error.detail?.code === "source_rule_version_conflict" ? "白名单规则已被其他操作更新，请刷新规则后重试。" : "记录已存在或数据版本已更新。请刷新后重试。"); }
      if (response.status === 503) { const error = await response.json(); throw new Error(error.detail?.code === "evidence_integrity_failed" ? "来源证据未通过完整性或密钥校验，暂时无法读取。请核对节点证据密钥与存储状态。" : error.detail?.code === "source_rule_capacity_reached" ? "白名单已达不同来源数量上限。仍可更新已有来源；新增来源需由维护者处理容量。" : "服务暂不可用，请检查控制端磁盘空间与运行状态。"); }
      throw new Error(`请求失败（${response.status}），请检查输入和服务状态。`);
    }
    if (requestToken !== state.token) throw new Error("会话已退出，请重新连接。");
    return response;
  } catch (error) {
    if (error.name === "AbortError") throw new Error("连接超时，请检查管理端是否在线。");
    throw error;
  } finally { clearTimeout(timeout); }
}
async function json(path, options) { const token = state.token; const data = await (await api(path, options)).json(); if (!token || token !== state.token) throw new Error("会话已退出，请重新连接。"); return data; }
function signOut() { $("detail").hidden = true; $("detail-empty").hidden = false; $("analysis-summary").replaceChildren(); state.token = ""; state.selected = null; state.detailRequest++; state.sessionRules = []; $("source-rule-rows").replaceChildren(); $("workspace").hidden = true; $("login").hidden = false; $("token").value = ""; clearEvidence(); clearProvisioning(); state.nodes = []; state.nodeAction = null; $("node-rows").replaceChildren(); $("alert-rows").replaceChildren(); $("session-rows").replaceChildren(); $("event-list").replaceChildren(); $("audit-rows").replaceChildren(); $("agent-event-rows").replaceChildren(); $("agent-baselines").replaceChildren(); $("agent-event-detail").hidden = true; state.agentEvents = []; state.agentBaselines = []; state.agentEditRef = ""; $("approval-token").value=""; $("connector-secret").value=""; $("decoy-body").value=""; ["decoy-list","connector-list","hit-list","delivery-rows"].forEach(id=>$(id).replaceChildren()); }
$("login-form").addEventListener("submit", async (event) => {
  event.preventDefault(); const button = event.currentTarget.querySelector("button"); button.disabled = true;
  state.token = $("token").value.trim(); $("login-error").textContent = "";
  try { const data = await json("/api/v1/overview"); $("token").value = ""; $("login").hidden = true; $("workspace").hidden = false; renderOverview(data); await openTab("overview"); }
  catch (error) { state.token = ""; $("login-error").textContent = error.message; }
  finally { button.disabled = false; }
});
$("logout").addEventListener("click", signOut);
async function openTab(tab) {
  if (!Object.hasOwn(workspaceTitles, tab)) return;
  if (state.tab === "policy" || tab === "policy") invalidatePolicy();
  if (state.tab === "sessions" && tab !== "sessions") state.activityRequest++;
  if (state.tab === "sessions" && tab !== "sessions") { clearEvidence(); clearSSHConnectionEvidence(); }
  if (state.tab === "agents" && tab !== "agents") clearAgentEvidence();
  state.tab = tab;
  document.querySelectorAll(".tab-panel").forEach((el) => { el.hidden = el.id !== `${tab}-panel`; });
  document.querySelectorAll(".nav-button").forEach((el) => { el.classList.toggle("active", el.dataset.tab === tab); if (el.dataset.tab === tab) el.setAttribute("aria-current", "page"); else el.removeAttribute("aria-current"); });
  const title = workspaceTitles[tab];
  $("page-title").textContent = title; $("crumb").textContent = title; $("notice").hidden = true;
  $("page-description").textContent = workspaceDescriptions[tab];
  document.title = `AgentHarbor · ${title}`;
  try { if (tab === "sources") { await loadSourceRules(); return; } if (["policy", "sessions", "nodes", "agents", "operations"].includes(tab)) await loadNodes(); if (tab === "operations") {await loadOperations();return;} if (tab === "nodes") return; if (tab === "agents") { await loadAgentWorkspace(); return; } if (tab === "alerts") { await loadAlerts(); return; } if (tab === "policy") await loadPolicy(); else if (tab === "audit") await loadAudit(); else await refresh(); }
  catch (error) { notify(error.message, true); }
}
document.querySelectorAll(".nav-button").forEach((el) => el.addEventListener("click", () => openTab(el.dataset.tab)));
document.querySelectorAll(".table-scroll").forEach((el) => { el.tabIndex = 0; el.setAttribute("role", "region"); el.setAttribute("aria-label", "数据列表，可横向滚动查看完整列"); });
$("open-policy").addEventListener("click", () => openTab("policy"));
$("view-alerts").addEventListener("click", () => openTab("alerts"));
$("view-nodes").addEventListener("click", () => openTab("nodes"));
$("review-signals").addEventListener("click", () => { openTab("aidecoy"); loadAIDecoy().catch((error) => notify(error.message, true)); });
$("outer-logout").hidden = location.protocol !== "https:";
function renderOperationalSummary(data) {
  const offline = data.sensors.filter((sensor) => data.server_time - sensor.last_seen >= 90);
  const pending = data.sensors.reduce((total, sensor) => total + sensor.pending, 0);
  const planted = data.counters.planted || 0;
  const uses = data.counters.credential_uses || 0;
  const active = data.counters.active || 0;
  if (planted || uses) {
    $("brief-title").textContent = planted ? `${num(planted)} 个会话出现诱饵命中` : `投放凭据被使用 ${num(uses)} 次`;
    $("brief-description").textContent = `近 15 分钟活跃 ${num(active)}。未关闭告警 ${num(data.counters.alerts_open || 0)}。`;
  } else if (data.counters.sessions) {
    $("brief-title").textContent = `${num(data.counters.sessions)} 个会话`;
    $("brief-description").textContent = `近 15 分钟活跃 ${num(active)}。未关闭告警 ${num(data.counters.alerts_open || 0)}。`;
  } else {
    $("brief-title").textContent = "暂无会话";
    $("brief-description").textContent = "节点上线后，最近活动将显示在下方。";
  }
  $("brief-status").textContent = offline.length ? "节点超时" : data.sensors.length ? "在线" : "等待节点";
  $("brief-status").className = `badge ${offline.length ? "warn" : data.sensors.length ? "good" : ""}`;
  const attention = $("attention-list"); attention.replaceChildren();
  function item(title, description, buttonLabel, tab, tone, callback) {
    const row = node("article", undefined, "attention-item");
    const body = node("div"); body.append(node("h3", title), node("p", description));
    row.append(node("span", undefined, `attention-marker ${tone}`), body, actionButton(buttonLabel, callback || (() => openTab(tab))));
    attention.append(row);
  }
  item(planted || uses ? `诱饵命中 ${num(uses || planted)}` : "尚无诱饵命中", planted || uses ? "查看被使用的投放凭据。" : "投放凭据尚未被用于认证或调用。", "诱饵命中", "aidecoy", planted || uses ? "warn" : "good", () => { openTab("aidecoy"); loadAIDecoy().catch((error) => notify(error.message, true)); });
  item(data.counters.sessions ? `会话 ${num(data.counters.sessions)}` : "尚无会话", "按时间查看请求与命令。", "会话", "sessions", data.counters.sessions ? "good" : "");
  const summary = data.runtime_status?.node_summary;
  item(summary ? `${num(summary.online)} / ${num(summary.registered)} 节点在线` : offline.length ? `${num(offline.length)} 个探针心跳超时` : data.sensors.length ? `${num(data.sensors.length)} 个探针在线` : "尚未收到心跳",
    pending ? `${num(pending)} 条事件待发送，中心计数可能滞后。` : "心跳超时则总览不可用。", "节点", "nodes", offline.length || pending ? "warn" : "good");
  const capabilities = $("capability-list"); capabilities.replaceChildren();
  const rows = [
    ["策略", summary ? `观察 ${num(summary.modes.observe)}，交互验证 ${num(summary.modes.adaptive)}，暂停 ${num(summary.modes.paused)}` : `默认：${labels[data.policy.mode]}`],
    ["节点", summary ? `${num(summary.online)} 在线 / ${num(summary.registered)} 已注册` : (data.sensors.length ? `${num(data.sensors.length)} 路心跳正常` : "无心跳")],
    ["处置", "可在会话页限时封禁来源，或加入忽略名单"]
  ];
  for (const [label, description] of rows) { const row = node("div", undefined, "capability-row"); row.append(node("dt", label), node("dd", description)); capabilities.append(row); }
}
function renderRuntimeStatus(status) {
  $("runtime-status").hidden = !status;
  if (!status) return;
  const { node_summary: summary, agent, decoys, notifications } = status;
  $("runtime-node-summary").textContent = `已注册 ${num(summary.registered)} 台，在线 ${num(summary.online)} 台，已吊销 ${num(summary.revoked)} 台；${num(summary.overrides)} 台有效节点使用专属策略。`;
  const agentState = agent.gateway_online_nodes ? `${num(agent.gateway_online_nodes)} 台网关心跳正常` : agent.gateway_seen_nodes ? "已接入的网关心跳超时" : "尚未收到网关心跳";
  $("runtime-agent").textContent = `${agentState}；已配置 ${num(agent.baselines)} 条基线，留存 ${num(agent.actions)} 条动作，待发送 ${num(agent.pending)} 条。${agent.actions ? `最近动作 ${fmtTime(agent.last_action_at)}。` : "尚未观察到 Agent 动作。"}`;
  $("runtime-decoys").textContent = `${num(decoys.http_active)} 个有效 HTTP 诱饵，其中 ${num(decoys.http_discoverable)} 个提供公开发现路径。${decoys.http_discoverable ? "已生成路径不代表客户端读取。" : "当前没有可从业务线索发现的受管 HTTP 诱饵。"}`;
  const deliveries = notifications.deliveries;
  $("runtime-notifications").textContent = `${notifications.connectors ? `${num(notifications.active)} 个已启用连接器，${num(notifications.pending_approval)} 个待审批` : "尚未配置通知目的地"}；待发送 ${num((deliveries.pending || 0) + (deliveries.sending || 0))} 条，已送达 ${num(deliveries.delivered || 0)} 条，死信 ${num(deliveries.dead_letter || 0)} 条，重放待审批 ${num(deliveries.replay_approval || 0)} 条。`;
  const rows = $("effective-policy-rows"); rows.replaceChildren();
  for (const item of status.nodes) {
    const policy = item.effective_policy, row = node("tr"), identity = node("td"), current = node("td");
    identity.append(node("strong", item.label), node("small", item.id));
    if (item.revoked) identity.append(node("span", "凭据已吊销", "badge warn"));
    current.append(node("span", labels[policy.mode], "badge"), node("small", `版本 ${policy.version}；${policy.expires_at ? `到期 ${fmtTime(policy.expires_at)}` : "未设置到期时间"}`));
    if (policy.narrative_profile) current.append(node("small", `叙事表层：${policy.narrative_profile}`));
    row.append(identity, node("td", item.policy_source === "override" ? "节点专属" : "继承中心默认"), current, node("td", policy.mode === "adaptive" && policy.challenge_enabled && policy.sample_percent > 0 ? `投放，采样 ${policy.sample_percent}%` : `未投放；配置采样 ${policy.sample_percent}%`));
    rows.append(row);
  }
  $("effective-policy-empty").hidden = status.nodes.length > 0;
}
function renderOverview(data) {
  renderOperationalSummary(data);
  $("sessions-count").textContent = num(data.counters.sessions); $("events-count").textContent = num(data.counters.interactions);
  $("planted-count").textContent = num(data.counters.planted || data.counters.credential_uses || 0);
  $("alerts-open-count").textContent = num(data.counters.alerts_open || 0);
  $("planted-metric").classList.toggle("hot", (data.counters.planted || data.counters.credential_uses || 0) > 0);
  renderRecent(data.recent || []);
  $("current-mode").textContent = `中心默认：${labels[data.policy.mode]}`;
  $("mode-description").textContent = data.policy.expires_at ? `有效至 ${fmtTime(data.policy.expires_at)}，到期回到观察` : "未设置到期时间";
  $("model-state").hidden = true; $("model-budget").hidden = true;
  renderRuntimeStatus(data.runtime_status);
  const sensors = $("sensors"); sensors.replaceChildren();
  if (!data.sensors.length) sensors.append(node("p", "等待探针心跳。启动 sensor 服务后会自动注册。", "muted"));
  for (const sensor of data.sensors) {
    const row = node("div", undefined, "sensor-row");
    const online = data.server_time - sensor.last_seen < 90;
    row.append(node("strong", sensor.id), node("span", `${online ? "在线" : "心跳超时"} · ${fmtTime(sensor.last_seen)}`), node("span", `待发送事件 ${num(sensor.pending)}`)); sensors.append(row);
  }
  $("funnel").replaceChildren();
  for (const stage of ["observed", "probing", "engaged", "canary"]) { const row = node("div", undefined, "funnel-row"); row.append(node("span", labels[stage]), node("strong", num(data.states[stage] || 0))); $("funnel").append(row); }
  const svg = $("activity"); svg.replaceChildren(); const ns = "http://www.w3.org/2000/svg";
  const start = Math.floor(data.server_time / 3600) * 3600 - 23 * 3600;
  const values = Array.from({ length: 24 }, (_, i) => data.timeline.find((p) => p.hour === start + i * 3600)?.count || 0);
  const max = Math.max(1, ...values);
  $("activity-summary").textContent = `最近 24 小时共记录 ${num(values.reduce((total, count) => total + count, 0))} 次交互，最高每小时 ${num(Math.max(...values))} 次。`;
  for (let level = 0; level < 4; level++) { const line = document.createElementNS(ns, "line"); line.setAttribute("x1", "0"); line.setAttribute("x2", "800"); line.setAttribute("y1", String(15 + level * 45)); line.setAttribute("y2", String(15 + level * 45)); line.setAttribute("stroke", "#edf1f5"); svg.append(line); }
  values.forEach((value, i) => { const rect = document.createElementNS(ns, "rect"); const height = value ? Math.max(3, value / max * 140) : 2; rect.setAttribute("x", String(i * 33.2 + 5)); rect.setAttribute("y", String(165 - height)); rect.setAttribute("width", "22"); rect.setAttribute("height", String(height)); rect.setAttribute("rx", "2"); rect.setAttribute("fill", value ? "#4c91c5" : "#e3ebf2"); const title = document.createElementNS(ns, "title"); title.textContent = `${fmtTime(start + i * 3600)}: ${value} 次`; rect.append(title); svg.append(rect); });
  $("last-sync").textContent = `更新于 ${new Date().toLocaleTimeString("zh-CN", { hour12: false })}`;
}
async function loadSessions() {
  const request = ++state.sessionListRequest;
  const data = await json(`/api/v1/sessions?limit=20&offset=${state.offset}&classification=${encodeURIComponent($("classification").value)}&node_id=${encodeURIComponent($("node-filter").value)}&source_filter=${$("source-filter").value}`);
  if (request !== state.sessionListRequest || !state.token || state.tab !== "sessions") return;
  $("session-rows").replaceChildren(); $("session-empty").hidden = data.items.length !== 0;
  for (const session of data.items) {
    const row = node("tr", undefined, `session-row${session.id === state.selected ? " selected" : ""}`);
    row.dataset.sessionId = session.id;
    const origin = node("td"); const button = node("button", session.peer_ref.slice(0, 12)); button.type = "button"; button.setAttribute("aria-label", `查看会话 ${session.peer_ref.slice(0, 12)}`); origin.append(button, node("small", session.sensor_id)); if (session.source_suppressed) origin.append(node("small", "白名单来源"));
    const category = node("td"); category.append(node("span", labels[session.classification], `badge${session.classification === "suspected_agent" ? " warn" : ""}`));
    row.append(origin, node("td", session.transport.toUpperCase()), node("td", labels[session.state]), node("td", session.steps), category);
    row.addEventListener("click", () => loadDetail(session.id).catch((error) => notify(error.message, true))); $("session-rows").append(row);
  }
  $("previous-page").disabled = state.offset === 0; $("next-page").disabled = data.items.length < 20; $("page-number").textContent = `第 ${Math.floor(state.offset / 20) + 1} 页`;
}
async function loadDetail(id, append = false) {
  if (!append) {
    clearEvidence(); state.sessionRules = []; $("source-rule-status").textContent = "正在检查白名单…";
    $("detail").hidden = true; $("detail-empty").hidden = false;
    $("detail-empty").querySelector("h3").textContent = "正在读取访问记录";
    $("detail-empty").querySelector("p").textContent = "读取完成后再核查来源和处置，避免操作其他会话。";
  }
  const request = ++state.detailRequest;
  state.selected = id;
  let data;
  try { data = await json(`/api/v1/sessions/${id}?after=${append ? state.nextSeq : 0}`); }
  catch (error) {
    if (request !== state.detailRequest || state.selected !== id || !state.token || state.tab !== "sessions") return;
    if (!append) {
      state.selected = null;
      $("detail-empty").querySelector("h3").textContent = "访问记录读取失败";
      $("detail-empty").querySelector("p").textContent = "请重新选择记录或刷新列表后重试。";
    }
    throw error;
  }
  if (request !== state.detailRequest || state.selected !== id || !state.token || state.tab !== "sessions") return;
  state.nextSeq = data.next_seq; $("detail").hidden = false; $("detail-empty").hidden = true;
  document.querySelectorAll(".session-row").forEach((row) => row.classList.toggle("selected", row.dataset.sessionId === id));
  $("detail-id").textContent = `记录编号 ${data.id}`; $("detail-class").textContent = labels[data.classification];
  $("detail-class").className = `badge${data.classification === "suspected_agent" ? " warn" : ""}`;
  $("detail-meta").textContent = `${data.transport.toUpperCase()} · ${num(data.steps)} 次交互`;
  $("detail-signals").replaceChildren(...data.signals.map((signal) => node("span", labels[signal] || signal)));
  if (!append) $("event-list").replaceChildren();
  for (const event of data.events) {
    const entry = node("article", undefined, "event"); entry.dataset.seq = event.seq;
    const source = { rules: "规则场景响应", fallback: "保底响应", model: "模型辅助响应", llm: "模型辅助响应" }[event.response.source] || event.response.source;
    entry.append(node("h3", `第 ${event.seq} 次 · ${event.method} ${targets[event.target] || event.target}`), node("p", `${fmtTime(event.created)} · ${labels[event.state]} · ${source}`, "event-meta"));
    const details = node("details"); details.append(node("summary", "展开当时返回的内容"), node("pre", event.response.body)); entry.append(details); $("event-list").append(entry);
  }
  $("more-events").hidden = state.nextSeq >= data.steps;
  if (!append) {
    await Promise.all([loadAnalysis(id), readSourceIdentity(), loadSessionSourceRules()]);
    if (request !== state.detailRequest || state.selected !== id || !state.token || state.tab !== "sessions") return;
    if (matchMedia("(max-width: 1250px)").matches) $("investigation-title").scrollIntoView({ block: "start" });
  }
}

const sshStageLabels = { connected: "TCP 已接入", authenticated: "已通过仿真认证", closed: "已关闭" };
const sshReasonLabels = {
  client_closed: "客户端关闭", server_closed: "服务端关闭", handshake_failed: "握手失败", handshake_timeout: "握手超时",
  authentication_failed: "认证未通过", auth_failed: "认证未通过", idle_timeout: "空闲超时", lifetime_timeout: "连接时限已到",
  policy_paused: "策略暂停", source_blocked: "来源被封禁", capacity_rejected: "连接容量已满", connection_error: "连接中断",
  policy_unavailable: "策略暂不可用", unknown: "原因未确定"
};
Object.assign(sshReasonLabels, { paused: "策略暂停", blocked: "来源被封禁", capacity: "连接容量已满", server_shutdown: "服务端关闭", authentication_incomplete: "认证未完成", transport_closed: "传输连接结束", capture_failed: "连接采集失败" });
Object.assign(labels, { decoy_publication_changed: "诱饵发现设置已更新", ssh_connection_evidence_accessed: "SSH 连接证据已解密" });
function clearSSHConnectionEvidence() {
  state.sshEvidenceRequest++;
  $("ssh-evidence-content").textContent = "";
  $("ssh-evidence").hidden = true;
}
async function loadActivityGroups() {
  if (!state.token || state.tab !== "sessions" || !$("activity-groups").open) return;
  const request = ++state.activityRequest, token = state.token, scope = $("node-filter").value, filter = $("source-filter").value, offset = state.activityOffset;
  const current = () => request === state.activityRequest && token === state.token && scope === $("node-filter").value && filter === $("source-filter").value && offset === state.activityOffset && state.tab === "sessions" && $("activity-groups").open && !document.hidden;
  $("activity-groups").setAttribute("aria-busy", "true");
  $("activity-source-rows").replaceChildren(); $("activity-command-rows").replaceChildren();
  $("activity-source-empty").textContent = "正在读取分组。"; $("activity-source-empty").hidden = false;
  $("activity-command-empty").hidden = true;
  $("activity-previous").disabled = true; $("activity-next").disabled = true;
  try {
    const data = await json(`/api/v1/activity-groups?node_id=${encodeURIComponent(scope)}&source_filter=${filter}&limit=20&offset=${offset}`);
    if (!current()) return;
    for (const item of data.items) {
      const row = node("tr"), origin = node("td"), counts = node("td"), times = node("td"), action = node("td");
      origin.append(node("code", item.source_ref));
      if (item.source_suppressed) origin.append(node("span", "白名单来源", "badge"));
      counts.append(node("span", `${num(item.interactions)} 次交互 / ${num(item.commands)} 条命令`), node("small", `${num(item.distinct_commands)} 种已保存指纹`));
      times.append(node("small", fmtTime(item.first_seen)), node("small", fmtTime(item.last_seen)));
      action.append(item.sample_session_id ? actionButton("调查样本会话", () => loadDetail(item.sample_session_id)) : node("small", "尚无登录会话"));
      row.append(origin, node("td", `${num(item.sessions)} / ${num(item.connections)}`), counts, times, action); $("activity-source-rows").append(row);
    }
    for (const item of data.commands) {
      const row = node("tr"), fingerprint = node("td"), times = node("td"), action = node("td");
      fingerprint.append(node("code", item.source_ref), node("code", item.command_ref));
      times.append(node("small", fmtTime(item.first_seen)), node("small", fmtTime(item.last_seen)));
      action.append(actionButton("调查样本会话", () => loadDetail(item.sample_session_id)));
      row.append(fingerprint, node("td", num(item.count)), times, action); $("activity-command-rows").append(row);
    }
    $("activity-source-empty").textContent = "近 24 小时入库记录中没有符合筛选条件的来源事件。";
    $("activity-source-empty").hidden = data.items.length > 0; $("activity-command-empty").hidden = data.commands.length > 0;
    $("activity-previous").disabled = offset === 0; $("activity-next").disabled = Math.max(data.items.length, data.commands.length) < 20 || offset >= 10000;
    $("activity-page").textContent = `第 ${Math.floor(offset / 20) + 1} 页分组`;
  } catch (error) {
    if (current()) { $("activity-source-empty").textContent = "分组读取失败，请刷新重试。"; throw error; }
  } finally {
    if (request === state.activityRequest) $("activity-groups").setAttribute("aria-busy", "false");
  }
}
$("activity-groups").addEventListener("toggle", () => {
  if (!$("activity-groups").open) { state.activityRequest++; $("activity-groups").setAttribute("aria-busy", "false"); return; }
  loadActivityGroups().catch((error) => notify(error.message, true));
});
$("activity-refresh").addEventListener("click", () => loadActivityGroups().catch((error) => notify(error.message, true)));
for (const id of ["node-filter", "source-filter"]) $(id).addEventListener("change", () => {
  state.activityOffset = 0; state.activityRequest++;
  loadActivityGroups().catch((error) => notify(error.message, true));
});
for (const [id, direction] of [["activity-previous", -1], ["activity-next", 1]]) $(id).addEventListener("click", () => {
  state.activityOffset = Math.max(0, Math.min(10000, state.activityOffset + direction * 20));
  loadActivityGroups().catch((error) => notify(error.message, true));
});
async function loadSSHConnections() {
  if (!state.token || state.tab !== "sessions" || !$("ssh-connections").open) return;
  const request = ++state.sshListRequest;
  const data = await json(`/api/v1/ssh-connections?limit=20&offset=${state.sshOffset}&node_id=${encodeURIComponent($("node-filter").value)}&source_filter=${$("source-filter").value}`);
  if (request !== state.sshListRequest || !state.token || state.tab !== "sessions" || !$("ssh-connections").open) return;
  $("ssh-connection-rows").replaceChildren();
  $("ssh-connection-empty").hidden = data.items.length > 0;
  for (const item of data.items) {
    const row = node("tr"), origin = node("td"), progress = node("td"), actions = node("td");
    row.dataset.connectionId = item.id;
    origin.append(node("strong", fmtTime(item.opened_at || item.last_seen)), node("small", item.node_id), node("code", item.peer_ref.slice(0, 12)));
    if (item.source_suppressed) origin.append(node("small", "白名单来源"));
    progress.append(node("span", sshStageLabels[item.stage] || item.stage, "badge"));
    if (item.reason) progress.append(node("small", sshReasonLabels[item.reason] || item.reason));
    if (item.phase_missing) progress.append(node("small", "部分阶段未留存，请核对队列或保留期限"));
    if (item.handshake_complete) progress.append(node("small", item.authenticated ? "握手与仿真认证完成" : "握手完成"));
    actions.append(actionButton("查看来源与证据", async () => {
      clearSSHConnectionEvidence();
      const generation = state.sshEvidenceRequest;
      const current = () => state.token && state.tab === "sessions" && $("ssh-connections").open && !document.hidden && generation === state.sshEvidenceRequest;
      const evidence = await json(`/api/v1/ssh-connections/${item.id}/evidence`, { method: "POST" });
      if (!current()) return;
      $("ssh-evidence-content").textContent = JSON.stringify(evidence, null, 2);
      $("ssh-evidence").hidden = false;
    }));
    if (item.session_id) actions.append(actionButton("查看登录会话", () => loadDetail(item.session_id)));
    row.append(origin, progress, node("td", `${num(item.auth_attempts)} / ${num(item.commands)}`), node("td", item.closed_at ? `${num(item.duration_ms)} 毫秒` : "连接尚未关闭"), actions);
    $("ssh-connection-rows").append(row);
  }
  $("ssh-previous").disabled = state.sshOffset === 0;
  $("ssh-next").disabled = data.items.length < 20;
  $("ssh-page").textContent = `第 ${Math.floor(state.sshOffset / 20) + 1} 页`;
}
$("ssh-connections").addEventListener("toggle", () => {
  if (!$("ssh-connections").open) { clearSSHConnectionEvidence(); state.sshListRequest++; return; }
  loadSSHConnections().catch((error) => notify(error.message, true));
});
$("ssh-refresh").addEventListener("click", () => loadSSHConnections().catch((error) => notify(error.message, true)));
$("ssh-hide-evidence").addEventListener("click", clearSSHConnectionEvidence);
$("logout").addEventListener("click", () => { clearSSHConnectionEvidence(); state.sshListRequest++; state.sshOffset = 0; $("ssh-connection-rows").replaceChildren(); });
for (const id of ["node-filter", "source-filter"]) $(id).addEventListener("change", () => {
  clearSSHConnectionEvidence(); state.sshOffset = 0;
  loadSSHConnections().catch((error) => notify(error.message, true));
});
for (const [id, direction] of [["ssh-previous", -1], ["ssh-next", 1]]) $(id).addEventListener("click", () => {
  clearSSHConnectionEvidence(); state.sshOffset = Math.max(0, state.sshOffset + direction * 20);
  loadSSHConnections().catch((error) => notify(error.message, true));
});

$("more-events").addEventListener("click", () => loadDetail(state.selected, true).catch((error) => notify(error.message, true)));
$("classification").addEventListener("change", () => { state.offset = 0; loadSessions().catch((error) => notify(error.message, true)); });
$("source-filter").addEventListener("change", () => { state.offset = 0; loadSessions().catch((error) => notify(error.message, true)); });
$("previous-page").addEventListener("click", () => { state.offset = Math.max(0, state.offset - 20); loadSessions().catch((error) => notify(error.message, true)); });
$("next-page").addEventListener("click", () => { state.offset += 20; loadSessions().catch((error) => notify(error.message, true)); });
function policyPath(scope = $("policy-node").value) { return scope ? `/api/v1/nodes/${encodeURIComponent(scope)}/policy` : "/api/v1/policy"; }
function updatePolicyControls() {
  const ready = state.token && state.tab === "policy" && state.policy && !state.policyLoading && !state.policySaving && state.policyScope === $("policy-node").value && state.policyToken === state.token;
  $("policy-form").querySelectorAll("input, select, button").forEach((control) => { control.disabled = !ready; });
  $("reset-node-policy").hidden = !$("policy-node").value;
  $("policy-form").setAttribute("aria-busy", String(state.policyLoading || state.policySaving));
}
function invalidatePolicy() {
  state.policyRequest++; state.policy = null; state.policyScope = null; state.policyToken = ""; state.policyLoading = false;
  updatePolicyControls();
}
async function loadPolicy() {
  if (!state.token || state.tab !== "policy") return;
  const request = ++state.policyRequest, scope = $("policy-node").value, token = state.token;
  const current = () => request === state.policyRequest && scope === $("policy-node").value && token === state.token && state.tab === "policy";
  state.policy = null; state.policyLoading = true; updatePolicyControls();
  $("policy-version").textContent = "正在读取"; $("expiry").textContent = "正在读取所选范围的策略。";
  try {
    const policy = await json(policyPath(scope));
    if (!current()) return;
    state.policy = policy; state.policyScope = scope; state.policyToken = token;
    document.querySelector(`input[name=mode][value=${policy.mode}]`).checked = true;
    $("sample-percent").value = policy.sample_percent; $("challenge").checked = policy.challenge_enabled;
    $("narrative-profile").value = policy.narrative_profile || "";
    $("policy-version").textContent = `版本 ${policy.version}`;
    $("expiry").textContent = policy.expires_at ? `当前策略到期：${fmtTime(policy.expires_at)}` : "当前策略未设置到期时间。";
  } catch (error) {
    if (current()) { $("expiry").textContent = "策略读取失败，请刷新后重试。"; throw error; }
  } finally {
    if (current()) { state.policyLoading = false; updatePolicyControls(); }
  }
}
$("policy-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!state.policy || state.policyLoading || state.policySaving || state.policyScope !== $("policy-node").value || state.policyToken !== state.token) return;
  const scope = state.policyScope, token = state.token, request = state.policyRequest, mutation = ++state.policyMutation;
  const body = JSON.stringify({ expected_version: state.policy.version, mode: document.querySelector("input[name=mode]:checked").value, challenge_enabled: $("challenge").checked, sample_percent: Number($("sample-percent").value), narrative_profile: $("narrative-profile").value, ttl_seconds: Number($("ttl").value) });
  const current = () => token === state.token && scope === $("policy-node").value && request === state.policyRequest && state.tab === "policy";
  state.policySaving = true; updatePolicyControls();
  try { await json(policyPath(scope), { method: "PUT", body }); if (current()) { await loadPolicy(); if (token === state.token && scope === $("policy-node").value && state.tab === "policy") notify("策略已保存。有效期结束后自动回到观察模式。"); } }
  catch (error) { if (current()) notify(error.message, true); }
  finally { if (mutation === state.policyMutation) { state.policySaving = false; updatePolicyControls(); } }
});
async function loadAudit() {
  const data = await json("/api/v1/audit"); $("audit-state").textContent = data.valid ? "审计链校验通过" : "审计链校验失败"; $("audit-state").className = `badge ${data.valid ? "good" : "warn"}`;
  $("audit-rows").replaceChildren();
  for (const entry of data.items) { const row = node("tr"), cell = node("td"), details = node("details"); details.append(node("summary", "查看操作详情"), node("pre", entry.detail)); cell.append(details); row.append(node("td", entry.id), node("td", fmtTime(entry.created)), node("td", labels[entry.action] || entry.action), cell); $("audit-rows").append(row); }
  if (!data.items.length) { const row = node("tr"); const cell = node("td", "暂无操作记录。保存策略或导出事件后会自动记录。"); cell.colSpan = 4; row.append(cell); $("audit-rows").append(row); }
}
async function refresh() {
  if (!state.token || state.refreshing) return;
  state.refreshing = true;
  try { renderOverview(await json("/api/v1/overview")); if (state.tab === "sessions" && !$("session-rows").contains(document.activeElement)) { await loadSessions(); if (!$("ssh-connections").contains(document.activeElement)) await loadSSHConnections(); if (!$("activity-groups").contains(document.activeElement)) await loadActivityGroups(); } else if (state.tab === "agents") await loadAgentWorkspace(); }
  catch (error) { notify(error.message, true); }
  finally { state.refreshing = false; }
}
$("refresh").addEventListener("click", async () => { if (state.tab === "sources") await loadSourceRules().catch((e)=>notify(e.message,true)); else if (state.tab === "operations") await loadOperations().catch((e)=>notify(e.message,true)); else if (state.tab === "nodes") await loadNodes().catch((e) => notify(e.message, true)); else if (state.tab === "alerts") await loadAlerts().catch((e) => notify(e.message, true)); else if (state.tab === "policy") await loadPolicy().catch((e) => notify(e.message, true)); else if (state.tab === "audit") await loadAudit().catch((e) => notify(e.message, true)); else if (state.tab === "agents") await loadAgentWorkspace().catch((e) => notify(e.message, true)); else await refresh(); });
$("export").addEventListener("click", async () => {
  const button = $("export"); button.disabled = true;
  try { const response = await api("/api/v1/events/export?limit=10000"); const url = URL.createObjectURL(await response.blob()); const link = node("a"); link.href = url; link.download = "agentharbor-events.jsonl"; document.body.append(link); link.click(); link.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000); notify("已导出最多 10,000 条最新脱敏事件。"); }
  catch (error) { notify(error.message, true); } finally { button.disabled = false; }
});
setInterval(() => { if (state.token && !document.hidden && ["overview", "sessions", "agents"].includes(state.tab)) refresh(); }, 5000);

Object.assign(labels, { node_created: "节点注册", node_rotated: "节点凭据轮换", node_revoked: "节点凭据吊销", node_policy_reset: "节点恢复默认策略", evidence_accessed: "取证数据解密", source_contained: "来源限时封禁", source_released: "来源解除封禁", investigation_exported: "调查包导出", agent_trace: "工具调用格式线索", instruction_override: "提示覆盖语句", alert_changed: "告警状态修改", open: "待调查", acknowledged: "已接手", closed: "已关闭", high: "高", medium: "中" });
Object.assign(labels, { source_identity_accessed: "查看来源地址", source_rule_created: "添加降噪白名单", source_rule_updated: "更新降噪白名单", source_rule_revoked: "撤销降噪白名单" });
function actionButton(text, callback) {
  const button = node("button", text); button.type = "button";
  button.addEventListener("click", async () => { button.disabled = true; try { await callback(); } catch (error) { notify(error.message, true); } finally { button.disabled = false; } });
  return button;
}
function syncNodeSelect(id, defaultText) {
  const select = $(id), previous = select.value;
  select.replaceChildren(new Option(defaultText, ""), ...state.nodes.map((item) => new Option(`${item.label} (${item.id})`, item.id)));
  if (state.nodes.some((item) => item.id === previous)) select.value = previous;
}
async function loadNodes() {
  const data = await json("/api/v1/nodes"); state.nodes = data.items;
  $("node-capacity").textContent = `${data.items.length} / ${data.limit} 台已注册`;
  $("legacy-warning").hidden = !data.legacy_enabled; $("node-empty").hidden = data.items.length > 0;
  $("node-rows").replaceChildren();
  for (const item of data.items) {
    const row = node("tr"), identity = node("td"), health = node("td"), operations = node("td");
    identity.append(node("strong", item.label), node("small", item.id), node("span", item.revoked ? "凭据已吊销" : item.online ? "HTTP / SSH 在线" : "等待 HTTP / SSH 或心跳超时", `badge${item.revoked ? " warn" : item.online ? " good" : ""}`));
    for (const transport of ["http", "ssh", "agent"]) { const sensor = item.sensors.find((s) => s.id === `${item.id}-${transport}`); health.append(node("small", `${transport === "agent" ? "Agent（可选）" : transport.toUpperCase()}：${sensor ? `${sensor.online === false ? "心跳超时 · " : ""}${fmtTime(sensor.last_seen)}` : "尚未接入"}`)); }
    operations.append(actionButton("查看会话", async () => { await openTab("sessions"); $("node-filter").value = item.id; state.offset = 0; await loadSessions(); }), actionButton("配置策略", async () => { await openTab("policy"); $("policy-node").value = item.id; await loadPolicy(); }), actionButton("轮换凭据", () => reviewNodeAction(item, "rotate")), actionButton(item.evidence_key_ready ? "轮换证据密钥" : "重绑证据密钥", () => reviewNodeAction(item, "evidence")));
    if (!item.revoked) operations.append(actionButton("吊销凭据", () => reviewNodeAction(item, "revoke")));
    const policy = node("td", item.policy_override ? "节点专属" : "继承默认");
    if (item.effective_policy) { const effective = item.effective_policy; policy.append(node("small", labels[effective.mode]), node("small", effective.mode === "adaptive" && effective.challenge_enabled && effective.sample_percent > 0 ? `专属线索采样 ${effective.sample_percent}%` : "未投放专属线索")); if (effective.narrative_profile) policy.append(node("small", `叙事表层：${effective.narrative_profile}`)); policy.append(node("small", effective.expires_at ? `到期 ${fmtTime(effective.expires_at)}` : "未设置到期时间")); }
    row.append(identity, health, node("td", `${item.pending} 待发送 / ${item.sessions} 会话`), policy, operations); $("node-rows").append(row);
  }
  syncNodeSelect("node-filter", "全部节点"); syncNodeSelect("policy-node", "中心默认策略"); syncNodeSelect("agent-baseline-node", "选择节点"); syncNodeSelect("agent-node-filter", "全部节点");
}
function reviewNodeAction(item, action) {
  state.nodeAction = { id: item.id, version: item.version, action };
  if (action === "evidence") {
    $("node-action-description").textContent = `${item.evidence_key_ready ? "轮换" : "重绑"} ${item.label} (${item.id}) 的证据密钥后，请下载一次性配置片段，替换该节点 node.env 中的 TRAP_EVIDENCE_KEY，并重建 HTTP 和 SSH 容器。${item.evidence_key_ready ? "中心保留加密的历史密钥，既有证据和待发送队列仍可验证；每个节点最多保留 8 个历史密钥，满额后将拒绝继续轮换。历史密文不会改写。" : "该节点来自旧版本且尚无可用证据密钥；无法恢复之前未留存的密钥。"}`;
    $("confirm-node-action").textContent = "确认更新证据密钥";
  } else {
    $("node-action-description").textContent = `${action === "rotate" ? "轮换" : "吊销"} ${item.label} (${item.id}) 的接入凭据后，旧令牌立即失效。${action === "rotate" ? "请下载新令牌，更新该节点 node.env 中的 TRAP_SENSOR_TOKEN 并重建探针容器；其他密钥保持原值。" : "中心拒绝该节点上报；SSH 探针在策略缓存过期后暂停命令。恢复接入需要轮换凭据。"}`;
    $("confirm-node-action").textContent = action === "rotate" ? "确认轮换凭据" : "确认吊销凭据";
  }
  $("node-action").hidden = false;
}
$("cancel-node-action").addEventListener("click", () => { state.nodeAction = null; $("node-action").hidden = true; });
function showProvisioning(filename, content, description) {
  state.provisioning = { filename, content }; $("provisioning-description").textContent = description; $("provisioning").hidden = false;
}
function clearProvisioning() { state.provisioning = null; $("provisioning").hidden = true; }
$("clear-provisioning").addEventListener("click", clearProvisioning);
$("download-provisioning").addEventListener("click", () => {
  if (!state.provisioning) return;
  const url = URL.createObjectURL(new Blob([state.provisioning.content], { type: "text/plain;charset=utf-8" }));
  const link = node("a"); link.href = url; link.download = state.provisioning.filename; document.body.append(link); link.click(); link.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000);
});
$("node-form").addEventListener("submit", async (event) => {
  event.preventDefault(); const button = event.currentTarget.querySelector("button[type=submit]"); button.disabled = true;
  try {
    const data = await json("/api/v1/nodes", { method: "POST", body: JSON.stringify({ id: $("new-node-id").value.trim(), label: $("new-node-label").value.trim(), control_url: $("new-node-url").value.trim() }) });
    showProvisioning(`${data.id}.env`, data.deployment_env, `${data.id} 已注册。请立即下载专用配置；离开或刷新页面后无法再次读取。文件中含节点密钥。`);
    event.target.reset(); await loadNodes(); notify("节点已注册，等待部署探针。");
  } catch (error) { notify(error.message, true); } finally { button.disabled = false; }
});
$("confirm-node-action").addEventListener("click", async () => {
  const pending = state.nodeAction; if (!pending) return; const button = $("confirm-node-action"); button.disabled = true;
  try {
    const base = `/api/v1/nodes/${encodeURIComponent(pending.id)}`;
    let data;
    if (pending.action === "evidence") {
      data = await json(`${base}/evidence-key`, { method: "POST", body: JSON.stringify({ expected_version: pending.version }) });
      showProvisioning(`${data.id}.evidence-key.env`, data.node_env_fragment, "仅替换 node.env 中的 TRAP_EVIDENCE_KEY；不要用此文件覆盖整份配置。更新后重建 HTTP 和 SSH 容器。");
    } else {
      const path = `${base}/credentials`;
      data = pending.action === "rotate" ? await json(path, { method: "POST", body: JSON.stringify({ expected_version: pending.version }) }) : await json(`${path}?expected_version=${pending.version}`, { method: "DELETE" });
      if (data.sensor_token) showProvisioning(`${data.id}.credential.txt`, `TRAP_SENSOR_TOKEN=${data.sensor_token}\n`, "仅替换 node.env 中的 TRAP_SENSOR_TOKEN；不要用此文件覆盖整份配置。更新后重建 HTTP 和 SSH 容器。");
    }
    state.nodeAction = null; $("node-action").hidden = true; await loadNodes(); notify("节点凭据已更新，操作已审计。");
  } catch (error) { notify(error.message, true); } finally { button.disabled = false; }
});
$("node-filter").addEventListener("change", () => { state.offset = 0; loadSessions().catch((error) => notify(error.message, true)); });
$("policy-node").addEventListener("change", () => loadPolicy().catch((error) => notify(error.message, true)));
$("reset-node-policy").addEventListener("click", async () => {
  if (!state.policy || !state.policyScope || state.policyLoading || state.policySaving || state.policyScope !== $("policy-node").value || state.policyToken !== state.token) return;
  const scope = state.policyScope, token = state.token, request = state.policyRequest, version = state.policy.version, mutation = ++state.policyMutation;
  const current = () => token === state.token && scope === $("policy-node").value && request === state.policyRequest && state.tab === "policy";
  state.policySaving = true; updatePolicyControls();
  try { await json(`${policyPath(scope)}?expected_version=${version}`, { method: "DELETE" }); if (current()) { await loadPolicy(); if (token === state.token && scope === $("policy-node").value && state.tab === "policy") notify("该节点已恢复继承中心默认策略。"); } }
  catch (error) { if (current()) notify(error.message, true); }
  finally { if (mutation === state.policyMutation) { state.policySaving = false; updatePolicyControls(); } }
});
$("logout").addEventListener("click", () => { invalidatePolicy(); state.policyMutation++; state.policySaving = false; state.activityRequest++; $("activity-source-rows").replaceChildren(); $("activity-command-rows").replaceChildren(); });
async function loadAlerts() {
  const request = ++state.alertListRequest;
  const data = await json(`/api/v1/alerts?limit=20&offset=${state.alertOffset}&status=${encodeURIComponent($("alert-filter").value)}&source_filter=${$("alert-source-filter").value}`);
  if (request !== state.alertListRequest || !state.token || state.tab !== "alerts") return;
  $("alert-rows").replaceChildren(); $("alert-empty").hidden = data.items.length > 0;
  for (const item of data.items) {
    const row = node("tr"), origin = node("td"), classification = node("td"), actions = node("td");
    origin.append(node("span", fmtTime(item.updated)), node("small", item.sensor_id)); classification.append(node("span", labels[item.classification]), node("small", labels[item.status])); if (item.source_suppressed) classification.append(node("small", "白名单来源"));
    actions.append(actionButton("调查会话", async () => { await openTab("sessions"); await loadDetail(item.session_id); }));
    for (const [status, text] of [["acknowledged", "接手调查"], ["closed", "关闭告警"], ["open", "重新打开"]]) {
      if (status !== item.status) actions.append(actionButton(text, async () => { await json(`/api/v1/alerts/${item.id}`, { method: "PATCH", body: JSON.stringify({ expected_version: item.version, status }) }); await loadAlerts(); }));
    }
    row.append(origin, node("td", labels[item.severity]), classification, actions); $("alert-rows").append(row);
  }
  $("alerts-previous").disabled = state.alertOffset === 0; $("alerts-next").disabled = data.items.length < 20; $("alerts-page").textContent = `第 ${Math.floor(state.alertOffset / 20) + 1} 页`;
}
$("alert-filter").addEventListener("change", () => { state.alertOffset = 0; loadAlerts().catch((error) => notify(error.message, true)); });
$("alert-source-filter").addEventListener("change", () => { state.alertOffset = 0; loadAlerts().catch((error) => notify(error.message, true)); });
$("alerts-previous").addEventListener("click", () => { state.alertOffset = Math.max(0, state.alertOffset - 20); loadAlerts().catch((error) => notify(error.message, true)); });
$("alerts-next").addEventListener("click", () => { state.alertOffset += 20; loadAlerts().catch((error) => notify(error.message, true)); });
async function loadAnalysis(id) {
  const request = state.detailRequest;
  const data = await json(`/api/v1/sessions/${id}/analysis`);
  if (state.selected !== id || request !== state.detailRequest || !state.token || state.tab !== "sessions") return;
  const summary = $("analysis-summary"); summary.replaceChildren();
  const assessment = data.assessment;
  if (assessment) {
    const intro = node("section", undefined, "assessment-intro");
    intro.append(node("h3", assessment.headline), node("p", assessment.observed_summary), node("p", assessment.attention_reason));
    summary.append(intro);
    if (assessment.evidence_status.missing_events) intro.append(node("p", `有 ${num(assessment.evidence_status.missing_events)} 条历史事件已不在当前留存中，以下说明不覆盖缺失部分。`, "muted"));
    const chain = node("section", undefined, "assessment-section");
    chain.append(node("h3", "观察到的行为链"));
    const sequence = node("ol");
    for (const point of assessment.observed_chain) {
      const item = node("li"); item.append(node("strong", `${point.label}（第 ${point.seq} 次）`), node("small", point.detail)); sequence.append(item);
    }
    if (!assessment.observed_chain.length) chain.append(node("p", "没有足够的留存事件来重建行为链。"));
    else chain.append(sequence);
    summary.append(chain);
    const alternatives = node("section", undefined, "assessment-section");
    alternatives.append(node("h3", "判断时还要考虑什么"));
    const explanations = node("ul");
    for (const explanation of assessment.alternative_explanations) explanations.append(node("li", explanation.detail));
    alternatives.append(explanations); summary.append(alternatives);
    const next = node("section", undefined, "assessment-section"); next.append(node("h3", "接下来可以做什么"));
    for (const recommendation of assessment.recommended_actions) {
      const callbacks = {
        inspect_evidence: () => revealEvidence(false),
        inspect_related: () => { $("related-sessions").open = true; $("related-sessions").scrollIntoView({ block: "nearest" }); },
        review_policy: () => openTab("policy"),
        consider_containment: () => { $("contain-source").focus(); $("contain-source").scrollIntoView({ block: "nearest" }); }
      };
      if (callbacks[recommendation.action]) next.append(actionButton(recommendation.label, callbacks[recommendation.action]), node("small", recommendation.reason));
    }
    summary.append(next);
  }
  const related = node("details", undefined, "assessment-disclosure"); related.id = "related-sessions";
  related.append(node("summary", `关联访问记录（${num(data.related_sessions.length)} 条）`));
  if (!data.related_sessions.length) related.append(node("p", "当前留存中没有其他可关联会话。不同出口或证据缺失会影响关联结果。"));
  for (const session of data.related_sessions) related.append(actionButton(`${session.sensor_id} / ${session.transport.toUpperCase()}`, () => loadDetail(session.id)));
  summary.append(related);
  const technical = node("details", undefined, "assessment-disclosure");
  technical.append(node("summary", "规则、证据权重与技术映射"));
  technical.append(node("p", `规则版本 ${data.rule_version}。证据权重不是使用 AI 的概率。`));
  for (const signal of data.signal_explanations || []) technical.append(node("p", `${labels[signal.signal] || signal.signal}：${signal.basis} 对应留存事件 ${signal.events.map((event) => event.seq).join("、") || "已到期清理"}${signal.events_truncated ? "等" : ""}。`));
  for (const technique of data.techniques) technical.append(node("p", `${technique.id} ${technique.name}：${technique.basis}（行为映射）`));
  technical.append(node("p", (assessment?.limitations || data.limitations).join(" ")));
  summary.append(technical);
  $("source-correlation").textContent = `当前关联到 ${num(data.related_sessions.length)} 条其他会话。共享出口可能对应不同操作者，无法据此确定真实身份。`;
  $("containment-state").textContent = data.containment_expires_at ? `封禁指令有效至 ${fmtTime(data.containment_expires_at)}。仅作用于当前蜜罐，生效取决于探针同步。` : "本会话未设置来源封禁。其他会话的封禁指令可能仍独立生效。";
  $("release-source").disabled = !data.containment_expires_at;
}

function renderRuleOptions() {
  const select = $("rule-source"), previous = select.value;
  select.replaceChildren();
  for (const identity of state.sourceIdentities) {
    const rule = state.sessionRules.find((item) => item.source_ref === identity.source_ref);
    if (rule) select.add(new Option(`${identity.peer_ip} · ${identity.source_ref.slice(0, 12)}${rule.status === "active" ? "（已在名单中）" : ""}`, identity.source_ref));
  }
  if (Array.from(select.options).some((option) => option.value === previous)) select.value = previous;
  $("source-rule-toggle").disabled = !select.options.length;
}
async function readSourceIdentity() {
  const selected = state.selected, generation = state.evidenceGeneration, request = ++state.identityRequest;
  if (!selected || state.tab !== "sessions" || document.hidden) return;
  const current = () => selected === state.selected && generation === state.evidenceGeneration && request === state.identityRequest && state.token && state.tab === "sessions" && !document.hidden;
  $("source-read").disabled = true; $("source-address").textContent = "正在读取来源地址…";
  state.sourceIdentities = []; renderRuleOptions();
  try {
    const data = await json(`/api/v1/sessions/${selected}/source-identity`, { method: "POST" });
    if (!current()) return;
    state.sourceIdentities = data.items;
    $("source-address").replaceChildren();
    for (const item of data.items) {
      const entry = node("div", undefined, "source-identity");
      entry.append(node("strong", item.peer_ip), node("small", `${item.node_id || item.sensor_id} · ${item.protocol.toUpperCase()} · 第 ${item.seq} 次 · ${fmtTime(item.observed_at)}`));
      $("source-address").append(entry);
    }
    if (data.status === "unavailable") $("source-address").textContent = "没有可读取的来源地址";
    $("source-address-note").textContent = data.status === "unavailable"
      ? "当前留存中没有来源证据。旧记录、未开启采证或证据已到期时无法还原 IP。"
      : `已按每个来源读取最新一条证据，操作已审计。${data.truncated ? `这里只显示最新 ${data.limit} 个来源；其余来源请查看原始证据。` : ""}${data.limitations.join(" ")}`;
    $("hide-evidence").hidden = false; renderRuleOptions();
  } catch (error) {
    if (!current()) return;
    $("source-address").textContent = "来源地址读取失败";
    $("source-address-note").textContent = error.message;
    notify(error.message, true);
  } finally { if (current()) $("source-read").disabled = false; }
}
async function loadSessionSourceRules() {
  const selected = state.selected, request = state.detailRequest;
  if (!selected) return;
  try {
    const data = await json(`/api/v1/sessions/${selected}/source-rules`);
    if (selected !== state.selected || request !== state.detailRequest || state.tab !== "sessions" || !state.token) return;
    state.sessionRules = data.items;
    const active = data.items.filter((rule) => rule.status === "active");
    $("source-rule-status").textContent = data.source_suppressed
      ? "本会话所有已观测来源均在限时白名单中；选择“隐藏白名单来源”时会隐藏该会话。"
      : data.unknown_source_events ? `有 ${data.unknown_source_events} 条留存事件没有可核实来源，因此会话继续显示。已加入名单的来源不影响这些记录。`
      : active.length ? `有 ${active.length} / ${data.items.length} 个来源在白名单中；仍有未核实来源，因此会话继续显示。`
      : "本会话未被白名单隐藏。采集、告警和来源封禁独立执行。";
    renderRuleOptions();
  } catch (error) {
    if (selected !== state.selected || request !== state.detailRequest || state.tab !== "sessions" || !state.token) return;
    state.sessionRules = []; renderRuleOptions();
    $("source-rule-status").textContent = `白名单状态读取失败：${error.message}`;
  }
}
async function loadSourceRules() {
  const request = ++state.sourceRuleRequest;
  const data = await json(`/api/v1/source-rules?status=${$("source-rule-filter").value}&limit=50&offset=${state.sourceRuleOffset}`);
  if (request !== state.sourceRuleRequest || state.tab !== "sources" || !state.token) return;
  const rows = $("source-rule-rows"); rows.replaceChildren();
  for (const rule of data.items) {
    const row = node("tr"), identity = node("td"), status = node("td"), actions = node("td");
    row.dataset.sourceRef = rule.source_ref;
    identity.append(node("code", rule.source_ref), node("small", `更新于 ${fmtTime(rule.updated)} · 版本 ${rule.version}`));
    status.append(node("span", { active: "生效中", expired: "已到期", revoked: "已撤销" }[rule.status], `badge ${rule.status === "active" ? "good" : ""}`), node("small", `到期 ${fmtTime(rule.expires_at)}`));
    if (rule.status === "active") actions.append(actionButton("撤销并恢复显示", async () => {
      if (!confirm("撤销这条白名单规则？该来源的访问与告警会恢复显示，历史记录保持不变。")) return;
      await json(`/api/v1/source-rules/${rule.source_ref}?expected_version=${rule.version}`, { method: "DELETE" });
      await loadSourceRules(); notify("白名单已撤销，相关记录恢复显示。");
    }));
    else actions.append(node("span", "可在访问调查中重新核实后添加", "muted"));
    row.append(identity, node("td", rule.reason), status, actions); rows.append(row);
  }
  $("source-rule-empty").hidden = data.items.length > 0;
  $("source-rules-previous").disabled = state.sourceRuleOffset === 0;
  $("source-rules-next").disabled = data.items.length < data.limit;
  $("source-rules-page").textContent = `第 ${Math.floor(state.sourceRuleOffset / 50) + 1} 页`;
}
$("source-read").addEventListener("click", readSourceIdentity);
$("source-rule-toggle").addEventListener("click", () => {
  const form = $("source-rule-form"); form.hidden = !form.hidden;
  $("source-rule-toggle").setAttribute("aria-expanded", String(!form.hidden));
  if (!form.hidden) $("rule-reason").focus();
});
$("source-rule-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const selected = state.selected, request = state.detailRequest, source = $("rule-source").value;
  const rule = state.sessionRules.find((item) => item.source_ref === source);
  if (!selected || !rule || !state.sourceIdentities.some((item) => item.source_ref === source)) return;
  const button = event.currentTarget.querySelector("button[type=submit]"); button.disabled = true;
  try {
    await json(`/api/v1/sessions/${selected}/source-rules/${source}`, { method: "PUT", body: JSON.stringify({ reason: $("rule-reason").value.trim(), ttl_seconds: Number($("rule-ttl").value), expected_version: rule.version }) });
    if (selected !== state.selected || request !== state.detailRequest || state.tab !== "sessions") return;
    $("source-rule-form").hidden = true; $("source-rule-toggle").setAttribute("aria-expanded", "false"); $("rule-reason").value = "";
    await Promise.all([loadSessionSourceRules(), loadSessions()]);
    notify("限时白名单已保存。访问与告警列表按筛选项隐藏来源，采集和证据继续保留。");
  } catch (error) { if (selected === state.selected && state.tab === "sessions") { notify(error.message, true); await loadSessionSourceRules(); } }
  finally { button.disabled = false; }
});
$("source-rule-filter").addEventListener("change", () => { state.sourceRuleOffset = 0; loadSourceRules().catch((error) => notify(error.message, true)); });
$("source-rules-previous").addEventListener("click", () => { state.sourceRuleOffset = Math.max(0, state.sourceRuleOffset - 50); loadSourceRules().catch((error) => notify(error.message, true)); });
$("source-rules-next").addEventListener("click", () => { state.sourceRuleOffset += 50; loadSourceRules().catch((error) => notify(error.message, true)); });

function pauseReplay() { clearTimeout(state.replayTimer); state.replayTimer = null; $("replay-play").textContent = "播放"; }
function renderReplay() {
  const item = state.recordings[state.replayIndex];
  $("terminal-replay").hidden = !item;
  if (!item) return;
  const record = item.terminal;
  $("replay-position").max = String(state.recordings.length - 1); $("replay-position").value = String(state.replayIndex);
  $("replay-previous").disabled = state.replayIndex === 0; $("replay-next").disabled = state.replayIndex === state.recordings.length - 1;
  $("replay-meta").textContent = `第 ${state.replayIndex + 1} / ${state.recordings.length} 条 · 事件 ${item.seq} · 通道 ${(record.channel_id || "未记录").slice(0, 8)} · 会话 +${(record.offset_ms / 1000).toFixed(2)} 秒 · 退出码 ${record.exit_status}${record.output_truncated ? " · 输出已达上限" : ""}${record.input_rejected ? " · 输入被拒绝" : ""}`;
  $("replay-screen").textContent = `${record.cwd} $ ${record.stdin}\n${record.stdout}${record.stderr ? `\n[stderr]\n${record.stderr}` : ""}`;
}
function advanceReplay() {
  if (state.replayIndex >= state.recordings.length - 1) { pauseReplay(); return; }
  $("replay-play").textContent = "暂停";
  const delay = Math.min(10000, Math.max(100, (state.recordings[state.replayIndex + 1].terminal.offset_ms - state.recordings[state.replayIndex].terminal.offset_ms) / Number($("replay-speed").value)));
  state.replayTimer = setTimeout(() => { state.replayTimer = null; state.replayIndex++; renderReplay(); advanceReplay(); }, delay);
}
$("replay-play").addEventListener("click", () => { if (state.replayTimer !== null) { pauseReplay(); return; } if (state.replayIndex >= state.recordings.length - 1) state.replayIndex = 0; renderReplay(); advanceReplay(); });
$("replay-previous").addEventListener("click", () => { pauseReplay(); state.replayIndex = Math.max(0, state.replayIndex - 1); renderReplay(); });
$("replay-next").addEventListener("click", () => { pauseReplay(); state.replayIndex = Math.min(state.recordings.length - 1, state.replayIndex + 1); renderReplay(); });
$("replay-position").addEventListener("input", () => { pauseReplay(); state.replayIndex = Number($("replay-position").value); renderReplay(); });
$("replay-speed").addEventListener("change", () => { if (state.replayTimer !== null) { pauseReplay(); advanceReplay(); } });
function clearEvidence() {
  clearAgentEvidence(); state.detailRequest++; state.evidenceGeneration++; state.identityRequest++; state.sourceIdentities = [];
  $("source-address").replaceChildren(node("span", "来源地址已隐藏"));
  $("source-address-note").textContent = "重新读取会记录审计；来源地址可能是代理或共享出口，不能直接确定人员身份。";
  $("source-read").disabled = false; $("source-rule-toggle").disabled = true;
  $("source-rule-form").hidden = true; $("source-rule-toggle").setAttribute("aria-expanded", "false");
  $("rule-source").replaceChildren(); $("rule-reason").value = "";
  pauseReplay(); state.recordings = []; state.replayIndex = 0; $("replay-screen").textContent = ""; $("replay-meta").textContent = ""; $("terminal-replay").hidden = true; state.evidenceSeq = 0; state.reportSeq = 0; state.reportThrough = null; $("export-report").textContent = "导出调查包"; $("evidence-content").textContent = ""; $("evidence-content").hidden = true; $("hide-evidence").hidden = true; $("more-evidence").hidden = true; $("evidence-page").hidden = true;
}
async function revealEvidence(append) {
  if (!state.selected) return; const selected = state.selected, generation = state.evidenceGeneration;
  const data = await json(`/api/v1/sessions/${selected}/evidence?after=${append ? state.evidenceSeq : 0}`, { method: "POST" });
  if (selected !== state.selected || !state.token || generation !== state.evidenceGeneration || state.tab !== "sessions") return;
  pauseReplay();
  const recordings = data.items.filter((item) => item.observation.terminal).map((item) => ({ seq: item.seq, terminal: item.observation.terminal }));
  const unique = new Map((append ? state.recordings.concat(recordings) : recordings).map((item) => [item.seq, item]));
  state.recordings = Array.from(unique.values()).sort((a, b) => a.terminal.offset_ms - b.terminal.offset_ms || a.seq - b.seq);
  state.replayIndex = 0; renderReplay();
  state.evidenceSeq = data.next_seq; const output = data.items.length ? data.items.map((item) => JSON.stringify(item, null, 2)).join("\n") : "本页没有加密取证数据。旧会话或未启用取证的探针仅保存行为类别。";
  $("evidence-content").textContent = (append ? $("evidence-content").textContent + "\n" : "") + output;
  $("evidence-content").hidden = false; $("hide-evidence").hidden = false; $("more-evidence").hidden = data.items.length < data.limit; $("evidence-page").hidden = false;
  $("evidence-page").textContent = `已查看至事件 ${data.next_seq}。解密读取已记录审计；来源 IP 不代表人员身份。`;
}
$("reveal-evidence").addEventListener("click", () => revealEvidence(false).catch((error) => notify(error.message, true)));
$("more-evidence").addEventListener("click", () => revealEvidence(true).catch((error) => notify(error.message, true)));
$("hide-evidence").addEventListener("click", clearEvidence);
$("contain-source").addEventListener("click", async () => {
  const selected = state.selected; if (!selected || !confirm("下发 15 分钟蜜罐封禁指令？\n仅作用于本探针识别的来源，共享出口的其他访问者也可能受影响。实际执行取决于探针同步。")) return;
  const button = $("contain-source"); button.disabled = true;
  try { await json(`/api/v1/sessions/${selected}/containment`, { method: "POST", body: JSON.stringify({ ttl_seconds: 900 }) }); if (selected === state.selected) await loadAnalysis(selected); notify("封禁指令已下发，有效期 15 分钟。在线探针约 5 秒同步，SSH 在后续命令时检查。当前未提供节点执行确认。"); }
  catch (error) { notify(error.message, true); } finally { button.disabled = false; }
});
$("release-source").addEventListener("click", async () => {
  const selected = state.selected; if (!selected) return;
  const button = $("release-source"); button.disabled = true;
  try { await json(`/api/v1/sessions/${selected}/containment`, { method: "DELETE" }); if (selected === state.selected) await loadAnalysis(selected); notify("本会话的封禁指令已撤销，等待探针同步。同来源其他会话的封禁仍独立生效。"); }
  catch (error) { button.disabled = false; notify(error.message, true); }
});

$("export-report").addEventListener("click", async () => {
  if (!state.selected) return;
  const selected = state.selected, button = $("export-report"); button.disabled = true;
  try {
    const query = `after=${state.reportSeq}${state.reportThrough === null ? "" : `&through=${state.reportThrough}`}`;
    const report = await json(`/api/v1/sessions/${selected}/report?${query}`, { method: "POST" });
    if (state.selected !== selected || !state.token) return;
    const page = report.payload.page;
    const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: "application/json" }));
    const link = node("a"); link.href = url; link.download = `investigation-${selected}-${page.after}-${page.next_seq}.json`;
    document.body.append(link); link.click(); link.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000);
    state.reportSeq = page.has_more ? page.next_seq : 0;
    state.reportThrough = page.has_more ? page.through : null;
    button.textContent = page.has_more ? "导出下一页调查包" : "导出调查包";
    notify(`已导出 ${report.payload.events.length} 条事件与本页 IOC 候选，包含受限敏感证据。${page.has_more ? "请继续导出下一页，上限已固定。" : "本次事件范围已导出完成。"}可在中心使用 verify-report 校验。`);
  } catch (error) { notify(error.message, true); } finally { button.disabled = false; }
});


const agentLabels = {
  observed: "仅观察", review: "需要复核", contain_recommended: "建议暂停",
  read: "读取", list: "列举", write: "写入", delete: "删除", execute: "执行",
  connect: "连接", credential_use: "使用凭据",
  baseline_missing: "尚未设置允许行为范围", action_outside_baseline: "执行了未允许的操作",
  resource_outside_baseline: "访问了允许范围之外的资源", rate_outside_baseline: "10 分钟内的操作次数超出设定值",
  decoy_resource_accessed: "命中诱饵", credential_access: "访问凭据意图",
  instruction_override_pattern: "包含提示覆盖语句"
};
function splitAgentValues(raw) {
  return Array.from(new Set(String(raw).split(/[\n,]+/).map((value) => value.trim()).filter(Boolean)));
}
function resetAgentBaselineForm() {
  state.agentEditRef = "";
  $("agent-baseline-form").reset();
  $("agent-expected-version").value = "0";
  $("agent-max-actions").value = "60";
  $("agent-id").disabled = false;
  $("agent-id").required = true;
  $("cancel-agent-edit").hidden = true;
  $("agent-edit-state").textContent = "正在创建新基线。保存后列表会保留匿名引用，不保存原始 Agent ID。";
}
function editAgentBaseline(item) {
  state.agentEditRef = item.agent_ref;
  $("agent-baseline-node").value = item.node_id;
  $("agent-id").value = "";
  $("agent-id").disabled = true;
  $("agent-id").required = false;
  $("agent-allowed-actions").value = item.allowed_actions.join(",");
  $("agent-resource-prefixes").value = item.resource_prefixes.join("\n");
  $("agent-decoy-prefixes").value = item.decoy_prefixes.join("\n");
  $("agent-max-actions").value = item.max_actions_per_10m;
  $("agent-expected-version").value = item.version;
  $("agent-edit-state").textContent = `正在编辑匿名基线 ${item.agent_ref}，版本 ${item.version}。原始 Agent ID 不会从中心数据库还原。`;
  $("cancel-agent-edit").hidden = false;
  $("agent-baseline-form").scrollIntoView({ behavior: "smooth", block: "nearest" });
}
async function loadAgentBaselines() {
  const data = await json("/api/v1/agent-baselines");
  state.agentBaselines = data.items || [];
  const list = $("agent-baselines"); list.replaceChildren();
  $("agent-baseline-count").textContent = num(state.agentBaselines.length);
  $("agent-baseline-state").textContent = `${state.agentBaselines.length} 条`;
  if (!state.agentBaselines.length) list.append(node("p", "尚未设置允许范围。新代理行为会标为“需要复核”，可在这里定义哪些资源和操作属于正常活动。", "muted"));
  for (const item of state.agentBaselines) {
    const row = node("div", undefined, "compact-item"), body = node("div");
    body.append(node("strong", `${item.node_id} / ${item.agent_ref.slice(0, 12)}`), node("small", `版本 ${item.version} · 上限 ${item.max_actions_per_10m} 次/10 分钟`), node("small", `允许：${item.allowed_actions.join(", ") || "无"}`), node("small", `诱饵：${item.decoy_prefixes.join(", ") || "无"}`));
    row.append(body, actionButton("编辑", async () => editAgentBaseline(item)));
    list.append(row);
  }
}
async function loadAgentEvents() {
  const data = await json(`/api/v1/agent-events?limit=50&offset=${state.agentOffset}&node_id=${encodeURIComponent($("agent-node-filter").value)}&decision=${encodeURIComponent($("agent-decision-filter").value)}`);
  state.agentEvents = data.items || [];
  $("agent-event-rows").replaceChildren(); $("agent-event-empty").hidden = state.agentEvents.length !== 0;
  $("agent-events-count").textContent = num(state.agentEvents.length);
  $("agent-decoy-count").textContent = num(state.agentEvents.filter((item) => item.decoy).length);
  $("agent-contain-count").textContent = num(state.agentEvents.filter((item) => item.decision === "contain_recommended").length);
  $("agent-page").textContent = `第 ${Math.floor(state.agentOffset / 50) + 1} 页`;
  $("agent-health-label").textContent = state.agentEvents.length ? "事件已接收" : "暂无 Agent 事件";
  $("agent-health-label").className = `badge ${state.agentEvents.length ? "good" : ""}`;
  for (const item of state.agentEvents) {
    const row = node("tr"), when = node("td"), behavior = node("td"), risk = node("td"), reasons = node("td"), evidence = node("td");
    when.append(node("strong", fmtTime(item.created)), node("small", item.node_id));
    behavior.append(node("span", agentLabels[item.action] || item.action), node("small", `资源 ${item.resource_ref}`), node("small", `Agent ${item.agent_ref}`));
    const decision = node("span", agentLabels[item.decision] || item.decision, `badge ${item.decision === "contain_recommended" ? "warn" : item.decision === "observed" ? "good" : ""}`);
    risk.append(decision, node("small", item.decoy ? "已触碰合成诱饵，需核对用途" : "未命中诱饵"), node("small", `规则权重 ${item.risk}/100，不是恶意概率`));
    for (const reason of item.reasons || []) reasons.append(node("small", `• ${agentLabels[reason] || reason}`));
    evidence.append(actionButton("解密证据", async () => {
      const generation = state.evidenceGeneration;
      const detail = await json(`/api/v1/agent-events/${encodeURIComponent(item.id)}/evidence`, { method: "POST" });
      if (!state.token || state.tab !== "agents" || generation !== state.evidenceGeneration) return;
      $("agent-detail-meta").textContent = `${item.node_id} · ${item.id} · 解密读取已记入操作审计`;
      $("agent-evidence-content").textContent = JSON.stringify(detail, null, 2);
      $("agent-event-detail").hidden = false;
      $("agent-event-detail").scrollIntoView({ behavior: "smooth", block: "nearest" });
    }));
    row.append(when, behavior, risk, reasons, evidence); $("agent-event-rows").append(row);
  }
}
async function loadAgentWorkspace() {
  await Promise.all([loadAgentBaselines(), loadAgentEvents()]);
}
$("agent-node-filter").addEventListener("change", () => { state.agentOffset = 0; loadAgentEvents().catch((error) => notify(error.message, true)); });
$("agent-decision-filter").addEventListener("change", () => { state.agentOffset = 0; loadAgentEvents().catch((error) => notify(error.message, true)); });
$("agent-previous").addEventListener("click", () => { state.agentOffset = Math.max(0, state.agentOffset - 50); loadAgentEvents().catch((error) => notify(error.message, true)); });
$("agent-next").addEventListener("click", () => { state.agentOffset += 50; loadAgentEvents().catch((error) => notify(error.message, true)); });
$("cancel-agent-edit").addEventListener("click", resetAgentBaselineForm);
function clearAgentEvidence() { state.evidenceGeneration++; $("agent-event-detail").hidden = true; $("agent-evidence-content").textContent = ""; $("agent-detail-meta").textContent = ""; }
$("close-agent-evidence").addEventListener("click", clearAgentEvidence);
document.addEventListener("visibilitychange", () => { if (document.hidden) { clearEvidence(); clearSSHConnectionEvidence(); clearProvisioning(); $("approval-token").value = ""; $("connector-secret").value = ""; } });
$("agent-baseline-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = event.currentTarget.querySelector("button[type=submit]"); button.disabled = true;
  try {
    const agentID = $("agent-id").value.trim();
    const payload = {
      node_id: $("agent-baseline-node").value,
      expected_version: Number($("agent-expected-version").value),
      allowed_actions: splitAgentValues($("agent-allowed-actions").value),
      resource_prefixes: splitAgentValues($("agent-resource-prefixes").value),
      decoy_prefixes: splitAgentValues($("agent-decoy-prefixes").value),
      max_actions_per_10m: Number($("agent-max-actions").value)
    };
    const path = state.agentEditRef ? `/api/v1/agent-baselines/refs/${encodeURIComponent(state.agentEditRef)}` : `/api/v1/agent-baselines/${encodeURIComponent(agentID)}`;
    await json(path, { method: "PUT", body: JSON.stringify(payload) });
    resetAgentBaselineForm();
    await loadAgentBaselines();
    notify("Agent 行为基线已保存，操作已审计。");
  } catch (error) { notify(error.message, true); }
  finally { button.disabled = false; }
});

const operationLabels={active:"已启用",pending_approval:"待审批",rejected:"已驳回",revoked:"已撤销",deleted:"已删除",pending:"等待重试",sending:"投递中",delivered:"已送达",canceled:"已停止投递",retraction_pending:"撤回待送达",retracted:"撤回通知已送达",retraction_failed:"撤回失败",dead_letter:"死信",replay_approval:"重放待审批",unknown:"未核查",benign:"正常误触",malicious:"恶意行为"};
const decoyOutcomeLabels = { resolved: "成功返回内容", unavailable: "资源不可用", suppressed: "策略暂停", unknown: "返回结果未知", metadata: "仅请求响应头" };
async function loadOperations(){
 syncNodeSelect("decoy-node","选择节点");
 const [decoys,connectors,deliveries]=await Promise.all([json("/api/v1/decoys"),json("/api/v1/connectors"),json("/api/v1/deliveries")]);
 $("decoy-list").replaceChildren();for(const item of decoys.items){
 const row=node("article",undefined,"compact-item"),body=node("div");row.dataset.decoyId=item.id;body.append(node("strong",item.label),node("code",item.locator),node("small",item.node_id+" · "+item.transport+" · v"+item.version+" · "+operationLabels[item.status]),node("small","正常误触 "+item.benign_hits+" · 恶意 "+item.malicious_hits+" · 未核查 "+item.unknown_hits+" · 已核查误触占已核查比例 "+(item.normal_touch_ratio==null?"—":(item.normal_touch_ratio*100).toFixed(1)+"%")));
 const counts=node("div",undefined,"decoy-result-counts");for(const [label,key] of [["访问尝试","hits"],["成功返回","resolved_hits"],["不可用","unavailable_hits"],["策略暂停","suppressed_hits"],["仅响应头","metadata_hits"],["结果未知","unknown_outcome_hits"],["生成链接","discovery_links"]]){const metric=node("span");metric.append(document.createTextNode(label+" "),node("strong",num(item[key]??0)));counts.append(metric);}body.append(counts);
 if(item.transport==="http"){body.append(node("small",item.discoverable?"发现路径已开启：目录 → 配置 → 诱饵":"发现路径未开启"));}
 const actions=node("div",undefined,"operations-actions");actions.append(actionButton("命中核查",()=>loadHits(item.id)));if(item.status!=="deleted"){for(const [text,action] of [["轮换","rotate"],["撤销","revoke"],["删除","delete"]]){actions.append(actionButton(text,async()=>{await json("/api/v1/decoys/"+item.id+(action==="delete"?"":"/"+action),{method:action==="delete"?"DELETE":"POST",body:JSON.stringify({expected_version:item.version})});await loadOperations();notify("诱饵生命周期已更新，历史证据保留。");}));}}
 if(item.transport==="http"&&item.status==="active")actions.append(actionButton(item.discoverable?"关闭发现路径":"开启发现路径",async()=>{await json("/api/v1/decoys/"+item.id+"/publication",{method:"PUT",body:JSON.stringify({discoverable:!item.discoverable,expected_version:item.publication_version})});await loadOperations();notify(item.discoverable?"发现路径已关闭；既有访问记录保留。":"发现路径已开启，新配置响应将包含当前地址。");}));
 row.append(body,actions);$("decoy-list").append(row);
 }
 $("approver-status").textContent=connectors.approver_configured?"已配置独立审批身份。":"尚未配置 TRAP_APPROVER_TOKEN，连接器会保持待审批。";
 $("connector-list").replaceChildren();for(const item of connectors.items){const row=node("article",undefined,"compact-item"),body=node("div"),actions=node("div",undefined,"operations-actions");body.append(node("strong",item.label),node("small",item.url),node("small",operationLabels[item.status]+" · v"+item.version));
 if(item.status==="pending_approval"){for(const [text,action] of [["批准","approve"],["驳回","reject"]])actions.append(actionButton(text,async()=>{await approvalRequest("/api/v1/approvals/connectors/"+item.id+"/"+action,{expected_version:item.version});await loadOperations();}));}
 if(item.status!=="revoked")actions.append(actionButton("撤销连接器",async()=>{await json("/api/v1/connectors/"+item.id+"/revoke",{method:"POST",body:JSON.stringify({expected_version:item.version})});await loadOperations();}));
 row.append(body,actions);$("connector-list").append(row);}
 $("delivery-counts").textContent=Object.entries(deliveries.counts).map(([key,count])=>(operationLabels[key]||key)+" "+count).join(" · ")||"暂无外送事件。连接器获批后，新告警会自动进入队列。";
 $("delivery-rows").replaceChildren();for(const item of deliveries.items){const row=node("tr"),identity=node("td"),actions=node("td");identity.append(node("code",item.event_id),node("small",item.connector_id));
 if(item.status==="dead_letter")actions.append(actionButton("申请重放",async()=>{await json("/api/v1/deliveries/"+encodeURIComponent(item.id)+"/replay",{method:"POST"});await loadOperations();}));
 if(item.status==="replay_approval"){for(const [label,action] of [["批准重放","replay"],["驳回重放","reject"]])actions.append(actionButton(label,async()=>{await approvalRequest("/api/v1/approvals/deliveries/"+encodeURIComponent(item.id)+"/"+action,{});await loadOperations();}));}
 if(!item.retraction_of&&!["canceled","retraction_pending","retracted","retraction_failed"].includes(item.status))actions.append(actionButton(item.status==="delivered"?"发送撤回通知":"撤销投递",async()=>{await json("/api/v1/deliveries/"+encodeURIComponent(item.id)+"/cancel",{method:"POST"});await loadOperations();}));
 row.append(identity,node("td",operationLabels[item.status]||item.status),node("td",item.attempts+" / "+(item.status==="pending"?fmtTime(item.next_attempt):"—")),node("td",item.error_class||"—"),actions);$("delivery-rows").append(row);}
}
async function loadHits(id){const data=await json("/api/v1/decoys/"+id+"/hits");$("hit-detail").hidden=false;$("hit-list").replaceChildren();for(const item of data.items){const row=node("article",undefined,"compact-item"),body=node("div"),actions=node("div",undefined,"operations-actions");body.append(node("code",item.event_id),node("small",fmtTime(item.created)+" · v"+item.generation+" · "+operationLabels[item.disposition]),node("span",(decoyOutcomeLabels[item.outcome]||"返回结果未知")+(item.method?" · "+item.method:""),"badge"));for(const key of ["benign","malicious","unknown"])actions.append(actionButton(operationLabels[key],async()=>{await json("/api/v1/decoy-hits/"+item.event_id,{method:"PUT",body:JSON.stringify({disposition:key})});await loadHits(id);await loadOperations();}));row.append(body,actions);$("hit-list").append(row);}if(!data.items.length)$("hit-list").append(node("p","暂无访问尝试。","muted"));}
async function approvalRequest(path,body){const token=$("approval-token").value.trim();if(!token)throw new Error("请填写独立审批令牌。管理员令牌不能批准自己的外送配置。");try{return await json(path,{method:"POST",headers:{Authorization:"Bearer "+token},body:JSON.stringify(body)});}finally{$("approval-token").value="";}}
$("decoy-transport").addEventListener("change",()=>{const http=$("decoy-transport").value==="http";$("decoy-discoverable").disabled=!http;if(!http)$("decoy-discoverable").checked=false;});
$("decoy-form").addEventListener("submit",async event=>{event.preventDefault();const button=event.currentTarget.querySelector("button");button.disabled=true;try{await json("/api/v1/decoys",{method:"POST",body:JSON.stringify({node_id:$("decoy-node").value,transport:$("decoy-transport").value,label:$("decoy-label").value,media_type:$("decoy-media").value,body:$("decoy-body").value,discoverable:$("decoy-transport").value==="http"&&$("decoy-discoverable").checked})});$("decoy-body").value="";$("decoy-discoverable").checked=false;await loadOperations();notify("受管诱饵已创建，发现设置已保存。");}catch(error){notify(error.message,true);}finally{button.disabled=false;}});
$("connector-form").addEventListener("submit",async event=>{event.preventDefault();const button=event.currentTarget.querySelector("button");button.disabled=true;try{const id=crypto.randomUUID();await json("/api/v1/connectors/"+id,{method:"PUT",body:JSON.stringify({label:$("connector-label").value,url:$("connector-url").value,secret:$("connector-secret").value,expected_version:0})});await loadOperations();notify("外送配置已提交，独立审批通过后启用。");}catch(error){notify(error.message,true);}finally{$("connector-secret").value="";button.disabled=false;}});
// Keep credentials out of native form navigation until every handler is installed.
$("token").disabled = false;
updatePolicyControls();
$("login-form").querySelector("button[type=submit]").textContent = "连接控制台";
$("login-form").querySelector("button[type=submit]").disabled = false;
$("login-form").setAttribute("aria-busy", "false");
