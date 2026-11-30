"use strict";
const $ = (id) => document.getElementById(id);
const state = { token: "", tab: "overview", policy: null, selected: null, offset: 0, nextSeq: 0, refreshing: false, nodes: [], alertOffset: 0, nodeAction: null, provisioning: null, evidenceSeq: 0, reportSeq: 0, reportThrough: null, recordings: [], replayIndex: 0, replayTimer: null, evidenceGeneration: 0 };
const labels = { observed: "初次访问", probing: "持续探测", engaged: "深入交互", canary: "跟随探针", unknown: "待判断", automation: "自动化特征", suspected_agent: "疑似 Agent", sensitive_path: "敏感路径访问", sql_probe: "SQL 探测特征", shell_probe: "命令探测特征", scanner: "扫描器特征", semantic_followup: "跟随会话专属探针", challenge_issued: "已投放语义探针", observe: "观察模式", adaptive: "自适应诱捕", paused: "暂停诱捕", policy_changed: "策略修改", policy_expired: "策略到期回退", events_exported: "事件导出", retention_pruned: "数据到期清理" };
const targets = { root: "/", login: "/admin", config: "仿真配置", robots: "/robots.txt", status: "服务状态", projects: "项目目录", debug: "诊断页面", canary: "会话专属探针", unknown: "未识别资源", ssh_login: "SSH 登录", pwd: "pwd", ls: "ls", cat_config: "读取仿真配置", cat_passwd: "读取仿真账户文件", cd_app: "cd /srv/portal", cd_root: "cd /", id: "id", uname: "uname", whoami: "whoami", help: "help", exit: "exit" };
const fmtTime = (v) => new Date(v * 1000).toLocaleString("zh-CN", { hour12: false });
const num = (v) => Number(v).toLocaleString("zh-CN");
function node(tag, text, cls) { const el = document.createElement(tag); if (text !== undefined) el.textContent = text; if (cls) el.className = cls; return el; }
function notify(message, error = false) { $("notice").textContent = message; $("notice").className = error ? "notice error" : "notice"; $("notice").hidden = false; }
async function api(path, options = {}) {
  const requestToken = state.token;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10000);
  try {
    const response = await fetch(path, { ...options, signal: controller.signal, cache: "no-store", headers: { "Authorization": `Bearer ${state.token}`, ...(options.body ? { "Content-Type": "application/json" } : {}), ...options.headers } });
    if (!response.ok) {
      if (response.status === 401) throw new Error("认证失败，请检查管理员令牌或重新连接。");
      if (response.status === 409) { const error = await response.json(); throw new Error(error.detail?.code === "node_capacity_reached" ? "节点名额已满，请轮换已退役节点的凭据以复用该身份。" : "节点已存在或数据版本已更新。请刷新后重试。"); }
      if (response.status === 503) throw new Error("服务暂不可用，请检查控制端磁盘空间与运行状态。");
      throw new Error(`请求失败（${response.status}），请检查输入和服务状态。`);
    }
    if (requestToken !== state.token) throw new Error("会话已退出，请重新连接。");
    return response;
  } catch (error) {
    if (error.name === "AbortError") throw new Error("连接超时，请检查管理端是否在线。");
    throw error;
  } finally { clearTimeout(timeout); }
}
async function json(path, options) { return (await api(path, options)).json(); }
function signOut() { state.token = ""; state.selected = null; $("workspace").hidden = true; $("login").hidden = false; $("token").value = ""; clearEvidence(); clearProvisioning(); state.nodes = []; state.nodeAction = null; $("node-rows").replaceChildren(); $("alert-rows").replaceChildren(); $("session-rows").replaceChildren(); $("event-list").replaceChildren(); $("audit-rows").replaceChildren(); }
$("login-form").addEventListener("submit", async (event) => {
  event.preventDefault(); const button = event.currentTarget.querySelector("button"); button.disabled = true;
  state.token = $("token").value.trim(); $("login-error").textContent = "";
  try { const data = await json("/api/v1/overview"); $("token").value = ""; $("login").hidden = true; $("workspace").hidden = false; renderOverview(data); await openTab("overview"); }
  catch (error) { state.token = ""; $("login-error").textContent = error.message; }
  finally { button.disabled = false; }
});
$("logout").addEventListener("click", signOut);
async function openTab(tab) {
  if (state.tab === "sessions" && tab !== "sessions") clearEvidence();
  state.tab = tab;
  document.querySelectorAll(".tab-panel").forEach((el) => { el.hidden = el.id !== `${tab}-panel`; });
  document.querySelectorAll(".nav-button").forEach((el) => el.classList.toggle("active", el.dataset.tab === tab));
  const title = { overview: "诱捕工作台", sessions: "会话与证据", policy: "诱捕策略", audit: "操作审计", nodes: "节点管理", alerts: "告警调查" }[tab];
  $("page-title").textContent = title; $("crumb").textContent = title; $("notice").hidden = true;
  try { if (["policy", "sessions", "nodes"].includes(tab)) await loadNodes(); if (tab === "nodes") return; if (tab === "alerts") { await loadAlerts(); return; } if (tab === "policy") await loadPolicy(); else if (tab === "audit") await loadAudit(); else await refresh(); }
  catch (error) { notify(error.message, true); }
}
document.querySelectorAll(".nav-button").forEach((el) => el.addEventListener("click", () => openTab(el.dataset.tab)));
$("open-policy").addEventListener("click", () => openTab("policy"));
function renderOverview(data) {
  $("sessions-count").textContent = num(data.counters.sessions); $("events-count").textContent = num(data.counters.interactions);
  $("suspected-count").textContent = num(data.counters.suspected); $("active-count").textContent = num(data.counters.active);
  $("current-mode").textContent = labels[data.policy.mode];
  $("mode-description").textContent = data.policy.expires_at ? `有效至 ${fmtTime(data.policy.expires_at)}，到期回到观察模式` : "固定场景响应，持续记录行为";
  $("model-state").textContent = data.model.enabled ? "模型已配置" : "模型未配置 · 规则仿真运行中";
  $("model-budget").textContent = `今日模型调用 ${num(data.llm_calls_today)} / ${num(data.model.daily_limit)} 次；本进程成功 ${data.model.successes} 次，连续失败 ${data.model.failures} 次。`;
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
  for (let level = 0; level < 4; level++) { const line = document.createElementNS(ns, "line"); line.setAttribute("x1", "0"); line.setAttribute("x2", "800"); line.setAttribute("y1", String(15 + level * 45)); line.setAttribute("y2", String(15 + level * 45)); line.setAttribute("stroke", "#edf1f5"); svg.append(line); }
  values.forEach((value, i) => { const rect = document.createElementNS(ns, "rect"); const height = value ? Math.max(3, value / max * 140) : 2; rect.setAttribute("x", String(i * 33.2 + 5)); rect.setAttribute("y", String(165 - height)); rect.setAttribute("width", "22"); rect.setAttribute("height", String(height)); rect.setAttribute("rx", "2"); rect.setAttribute("fill", value ? "#4c91c5" : "#e3ebf2"); const title = document.createElementNS(ns, "title"); title.textContent = `${fmtTime(start + i * 3600)}: ${value} 次`; rect.append(title); svg.append(rect); });
  $("last-sync").textContent = `更新于 ${new Date().toLocaleTimeString("zh-CN", { hour12: false })}`;
}
async function loadSessions() {
  const data = await json(`/api/v1/sessions?limit=20&offset=${state.offset}&classification=${encodeURIComponent($("classification").value)}&node_id=${encodeURIComponent($("node-filter").value)}`);
  $("session-rows").replaceChildren(); $("session-empty").hidden = data.items.length !== 0;
  for (const session of data.items) {
    const row = node("tr", undefined, `session-row${session.id === state.selected ? " selected" : ""}`);
    const origin = node("td"); const button = node("button", session.peer_ref.slice(0, 12)); button.type = "button"; button.setAttribute("aria-label", `查看会话 ${session.peer_ref.slice(0, 12)}`); origin.append(button, node("small", session.sensor_id));
    const category = node("td"); category.append(node("span", labels[session.classification], `badge${session.classification === "suspected_agent" ? " warn" : ""}`));
    row.append(origin, node("td", session.transport.toUpperCase()), node("td", labels[session.state]), node("td", session.steps), category);
    row.addEventListener("click", () => loadDetail(session.id).catch((error) => notify(error.message, true))); $("session-rows").append(row);
  }
  $("previous-page").disabled = state.offset === 0; $("next-page").disabled = data.items.length < 20; $("page-number").textContent = `第 ${Math.floor(state.offset / 20) + 1} 页`;
}
async function loadDetail(id, append = false) {
  const data = await json(`/api/v1/sessions/${id}?after=${append ? state.nextSeq : 0}`);
  if (state.selected !== id) clearEvidence(); state.selected = id; await loadAnalysis(id); state.nextSeq = data.next_seq; $("detail").hidden = false; $("detail-empty").hidden = true;
  $("detail-id").textContent = data.id; $("detail-class").textContent = labels[data.classification];
  $("detail-class").className = `badge${data.classification === "suspected_agent" ? " warn" : ""}`;
  $("detail-meta").textContent = `${data.transport.toUpperCase()} · ${data.steps} 次交互 · 证据权重 ${data.score}/100（非 AI 概率）`;
  $("detail-signals").replaceChildren(...data.signals.map((signal) => node("span", labels[signal] || signal)));
  if (!append) $("event-list").replaceChildren();
  for (const event of data.events) {
    const entry = node("article", undefined, "event");
    entry.append(node("h3", `${event.seq}. ${event.method} ${targets[event.target] || event.target}`), node("p", `${fmtTime(event.created)} · ${labels[event.state]} · ${event.response.source}`, "event-meta"));
    const details = node("details"); details.append(node("summary", "查看仿真响应"), node("pre", event.response.body)); entry.append(details); $("event-list").append(entry);
  }
  $("more-events").hidden = state.nextSeq >= data.steps;
}
$("more-events").addEventListener("click", () => loadDetail(state.selected, true).catch((error) => notify(error.message, true)));
$("classification").addEventListener("change", () => { state.offset = 0; loadSessions().catch((error) => notify(error.message, true)); });
$("previous-page").addEventListener("click", () => { state.offset = Math.max(0, state.offset - 20); loadSessions().catch((error) => notify(error.message, true)); });
$("next-page").addEventListener("click", () => { state.offset += 20; loadSessions().catch((error) => notify(error.message, true)); });
function policyPath() { return $("policy-node").value ? `/api/v1/nodes/${encodeURIComponent($("policy-node").value)}/policy` : "/api/v1/policy"; }
async function loadPolicy() {
  state.policy = await json(policyPath()); $("reset-node-policy").hidden = !$("policy-node").value;
  document.querySelector(`input[name=mode][value=${state.policy.mode}]`).checked = true;
  $("sample-percent").value = state.policy.sample_percent; $("challenge").checked = state.policy.challenge_enabled;
  $("policy-version").textContent = `版本 ${state.policy.version}`;
  $("expiry").textContent = state.policy.expires_at ? `当前策略到期：${fmtTime(state.policy.expires_at)}` : "当前为默认观察策略";
}
$("policy-form").addEventListener("submit", async (event) => {
  event.preventDefault(); const button = event.currentTarget.querySelector("button[type=submit]"); button.disabled = true;
  try { await json(policyPath(), { method: "PUT", body: JSON.stringify({ expected_version: state.policy.version, mode: document.querySelector("input[name=mode]:checked").value, challenge_enabled: $("challenge").checked, sample_percent: Number($("sample-percent").value), ttl_seconds: Number($("ttl").value) }) }); await loadPolicy(); notify("策略已保存。有效期结束后自动回到观察模式。"); }
  catch (error) { notify(error.message, true); } finally { button.disabled = false; }
});
async function loadAudit() {
  const data = await json("/api/v1/audit"); $("audit-state").textContent = data.valid ? "审计链校验通过" : "审计链校验失败"; $("audit-state").className = `badge ${data.valid ? "good" : "warn"}`;
  $("audit-rows").replaceChildren();
  for (const entry of data.items) { const row = node("tr"); row.append(node("td", entry.id), node("td", fmtTime(entry.created)), node("td", labels[entry.action] || entry.action), node("td", entry.detail)); $("audit-rows").append(row); }
  if (!data.items.length) { const row = node("tr"); const cell = node("td", "暂无操作记录。保存策略或导出事件后会自动记录。"); cell.colSpan = 4; row.append(cell); $("audit-rows").append(row); }
}
async function refresh() {
  if (!state.token || state.refreshing) return;
  state.refreshing = true;
  try { renderOverview(await json("/api/v1/overview")); if (state.tab === "sessions") await loadSessions(); }
  catch (error) { notify(error.message, true); }
  finally { state.refreshing = false; }
}
$("refresh").addEventListener("click", async () => { if (state.tab === "nodes") await loadNodes().catch((e) => notify(e.message, true)); else if (state.tab === "alerts") await loadAlerts().catch((e) => notify(e.message, true)); else if (state.tab === "policy") await loadPolicy().catch((e) => notify(e.message, true)); else if (state.tab === "audit") await loadAudit().catch((e) => notify(e.message, true)); else await refresh(); });
$("export").addEventListener("click", async () => {
  const button = $("export"); button.disabled = true;
  try { const response = await api("/api/v1/events/export?limit=10000"); const url = URL.createObjectURL(await response.blob()); const link = node("a"); link.href = url; link.download = "agentharbor-events.jsonl"; document.body.append(link); link.click(); link.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000); notify("已导出最多 10,000 条最新脱敏事件。"); }
  catch (error) { notify(error.message, true); } finally { button.disabled = false; }
});
setInterval(() => { if (state.token && !document.hidden && ["overview", "sessions"].includes(state.tab)) refresh(); }, 5000);

Object.assign(labels, { node_created: "节点注册", node_rotated: "节点凭据轮换", node_revoked: "节点凭据吊销", node_policy_reset: "节点恢复默认策略", evidence_accessed: "取证数据解密", source_contained: "来源限时封禁", source_released: "来源解除封禁", investigation_exported: "调查包导出", agent_trace: "工具调用格式线索", instruction_override: "提示覆盖语句", alert_changed: "告警状态修改", open: "待调查", acknowledged: "已接手", closed: "已关闭", high: "高", medium: "中" });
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
    identity.append(node("strong", item.label), node("small", item.id), node("span", item.revoked ? "凭据已吊销" : item.online ? "两个探针在线" : "等待探针或心跳超时", `badge${item.revoked ? " warn" : item.online ? " good" : ""}`));
    for (const transport of ["http", "ssh"]) { const sensor = item.sensors.find((s) => s.id === `${item.id}-${transport}`); health.append(node("small", `${transport.toUpperCase()}：${sensor ? fmtTime(sensor.last_seen) : "尚未接入"}`)); }
    operations.append(actionButton("查看会话", async () => { await openTab("sessions"); $("node-filter").value = item.id; state.offset = 0; await loadSessions(); }), actionButton("配置策略", async () => { await openTab("policy"); $("policy-node").value = item.id; await loadPolicy(); }), actionButton("轮换凭据", () => reviewNodeAction(item, "rotate")));
    if (!item.revoked) operations.append(actionButton("吊销凭据", () => reviewNodeAction(item, "revoke")));
    row.append(identity, health, node("td", `${item.pending} 待发送 / ${item.sessions} 会话`), node("td", item.policy_override ? "节点专属" : "继承默认"), operations); $("node-rows").append(row);
  }
  syncNodeSelect("node-filter", "全部节点"); syncNodeSelect("policy-node", "中心默认策略");
}
function reviewNodeAction(item, action) {
  state.nodeAction = { id: item.id, version: item.version, action };
  $("node-action-description").textContent = `${action === "rotate" ? "轮换" : "吊销"} ${item.label} (${item.id}) 的接入凭据后，旧令牌立即失效。${action === "rotate" ? "请下载新令牌，更新该节点 node.env 中的 TRAP_SENSOR_TOKEN 并重建探针容器；其他密钥保持原值。" : "中心拒绝该节点上报；SSH 探针在策略缓存过期后暂停命令。恢复接入需要轮换凭据。"}`;
  $("confirm-node-action").textContent = action === "rotate" ? "确认轮换凭据" : "确认吊销凭据";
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
    const path = `/api/v1/nodes/${encodeURIComponent(pending.id)}/credentials`;
    const data = pending.action === "rotate" ? await json(path, { method: "POST", body: JSON.stringify({ expected_version: pending.version }) }) : await json(`${path}?expected_version=${pending.version}`, { method: "DELETE" });
    if (data.sensor_token) showProvisioning(`${data.id}.credential.txt`, `TRAP_SENSOR_TOKEN=${data.sensor_token}\n`, "仅替换 node.env 中的 TRAP_SENSOR_TOKEN；不要用此文件覆盖整份配置。更新后重建 HTTP 和 SSH 容器。");
    state.nodeAction = null; $("node-action").hidden = true; await loadNodes(); notify("节点凭据已更新，操作已审计。");
  } catch (error) { notify(error.message, true); } finally { button.disabled = false; }
});
$("node-filter").addEventListener("change", () => { state.offset = 0; loadSessions().catch((error) => notify(error.message, true)); });
$("policy-node").addEventListener("change", () => loadPolicy().catch((error) => notify(error.message, true)));
$("reset-node-policy").addEventListener("click", async () => {
  try { await json(`${policyPath()}?expected_version=${state.policy.version}`, { method: "DELETE" }); await loadPolicy(); notify("该节点已恢复继承中心默认策略。"); }
  catch (error) { notify(error.message, true); }
});
async function loadAlerts() {
  const data = await json(`/api/v1/alerts?limit=20&offset=${state.alertOffset}&status=${encodeURIComponent($("alert-filter").value)}`);
  $("alert-rows").replaceChildren(); $("alert-empty").hidden = data.items.length > 0;
  for (const item of data.items) {
    const row = node("tr"), origin = node("td"), classification = node("td"), actions = node("td");
    origin.append(node("span", fmtTime(item.updated)), node("small", item.sensor_id)); classification.append(node("span", labels[item.classification]), node("small", labels[item.status]));
    actions.append(actionButton("调查会话", async () => { await openTab("sessions"); await loadDetail(item.session_id); }));
    for (const [status, text] of [["acknowledged", "接手调查"], ["closed", "关闭告警"], ["open", "重新打开"]]) {
      if (status !== item.status) actions.append(actionButton(text, async () => { await json(`/api/v1/alerts/${item.id}`, { method: "PATCH", body: JSON.stringify({ expected_version: item.version, status }) }); await loadAlerts(); }));
    }
    row.append(origin, node("td", labels[item.severity]), classification, actions); $("alert-rows").append(row);
  }
  $("alerts-previous").disabled = state.alertOffset === 0; $("alerts-next").disabled = data.items.length < 20; $("alerts-page").textContent = `第 ${Math.floor(state.alertOffset / 20) + 1} 页`;
}
$("alert-filter").addEventListener("change", () => { state.alertOffset = 0; loadAlerts().catch((error) => notify(error.message, true)); });
$("alerts-previous").addEventListener("click", () => { state.alertOffset = Math.max(0, state.alertOffset - 20); loadAlerts().catch((error) => notify(error.message, true)); });
$("alerts-next").addEventListener("click", () => { state.alertOffset += 20; loadAlerts().catch((error) => notify(error.message, true)); });
async function loadAnalysis(id) {
  const data = await json(`/api/v1/sessions/${id}/analysis`); if (state.selected !== id || !state.token) return; const summary = $("analysis-summary"); summary.replaceChildren();
  summary.append(node("strong", "判断与关联依据"), node("p", `规则 ${data.rule_version}；关联 ${data.related_sessions.length} 个其他会话。${data.containment_expires_at ? `该来源在本探针封禁至 ${fmtTime(data.containment_expires_at)}。` : "该来源未在本会话设置封禁。"}`));
  for (const signal of data.signal_explanations || []) summary.append(node("p", `${labels[signal.signal] || signal.signal}：${signal.basis} 证据权重 ${signal.weight}；保留事件 ${signal.events.map((event) => event.seq).join("、") || "已到期清理"}${signal.events_truncated ? " 等" : ""}。`));
  for (const technique of data.techniques) summary.append(node("p", `${technique.id} ${technique.name}：${technique.basis}（行为映射）`));
  for (const related of data.related_sessions) summary.append(actionButton(`关联会话 ${related.sensor_id} / ${related.transport}`, () => loadDetail(related.id)));
  summary.append(node("small", data.limitations.join(" ")));
}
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
function clearEvidence() { state.evidenceGeneration++; pauseReplay(); state.recordings = []; state.replayIndex = 0; $("replay-screen").textContent = ""; $("replay-meta").textContent = ""; $("terminal-replay").hidden = true; state.evidenceSeq = 0; state.reportSeq = 0; state.reportThrough = null; $("export-report").textContent = "导出调查包"; $("evidence-content").textContent = ""; $("evidence-content").hidden = true; $("hide-evidence").hidden = true; $("more-evidence").hidden = true; $("evidence-page").hidden = true; }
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
  if (!state.selected) return;
  try { await json(`/api/v1/sessions/${state.selected}/containment`, { method: "POST", body: JSON.stringify({ ttl_seconds: 900 }) }); await loadAnalysis(state.selected); notify("已下发本探针来源封禁，最长 15 分钟。在线探针约 5 秒同步；SSH 在后续命令时关闭会话。共享出口可能影响其他来源用户。"); }
  catch (error) { notify(error.message, true); }
});
$("release-source").addEventListener("click", async () => {
  if (!state.selected) return;
  try { await json(`/api/v1/sessions/${state.selected}/containment`, { method: "DELETE" }); await loadAnalysis(state.selected); notify("本会话的封禁已解除，在线探针约 5 秒同步。同来源其他会话的封禁仍独立生效。"); }
  catch (error) { notify(error.message, true); }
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
