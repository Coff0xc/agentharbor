"use strict";
workspaceTitles.aidecoy = "AI 调用记录";
workspaceDescriptions.aidecoy = "关联投放位置、凭据验证与推理请求；请求行为本身不能确认 AI 身份。";
const aiPanel = node("section", undefined, "tab-panel");
aiPanel.id = "aidecoy-panel";
aiPanel.hidden = true;
const aiCard = node("section", undefined, "panel");
aiCard.append(node("h2", "合成模型 API 与凭据使用链"));
const aiStatus = node("p", "等待读取部署状态。", "muted");
const aiWarnings = node("div", undefined, "compact-list");
aiWarnings.setAttribute("role", "status");
const aiScenario = node("div", undefined, "compact-list");
const aiReload = actionButton("刷新记录", () => loadAIDecoy().catch(e => notify(e.message, true)));
const aiRows = node("tbody");
const aiTable = node("table"), aiHead = node("thead"), aiHeadRow = node("tr");
for (const title of ["发生时间", "投放 / 凭据", "动作 / 结果", "消息 / 工具 / 调用", "证据"]) aiHeadRow.append(node("th", title));
aiHead.append(aiHeadRow); aiTable.append(aiHead, aiRows);
const aiScroll = node("div", undefined, "table-scroll"); aiScroll.append(aiTable);
aiScroll.tabIndex = 0; aiScroll.setAttribute('role', 'region'); aiScroll.setAttribute('aria-label', 'AI API 观察记录，可横向滚动');
const aiEvidence = node("pre", undefined, "evidence-content"); aiEvidence.hidden = true;
aiCard.append(aiStatus, aiWarnings, aiScenario, aiReload, aiScroll, aiEvidence);
aiCard.append(node("p", "这里只表示服务收到合成凭据或推理请求。内容由客户端提交；当前 API 使用固定合成响应，不代表真实模型推理，也不证明访问者身份。", "muted"));
aiPanel.append(aiCard);
document.querySelector('#main-content > footer').before(aiPanel);
let aiGeneration = 0;
function clearAIDecoyEvidence() {
  aiGeneration++;
  aiEvidence.textContent = "";
  aiEvidence.hidden = true;
}
async function loadAIDecoy() {
  clearAIDecoyEvidence();
  const generation = aiGeneration, token = state.token;
  const data = await json("/api/v1/ai-decoy");
  if (generation !== aiGeneration || token !== state.token || state.tab !== "aidecoy" || document.hidden) return;
  aiRows.replaceChildren(); aiScenario.replaceChildren(); aiWarnings.replaceChildren();
  if (!data.configured) { aiStatus.textContent = "尚未配置 AI API 记录来源。"; return; }
  const stats = data.stats;
  aiStatus.textContent = `已保留 ${num(stats.events)} 条记录，容量 ${num(stats.capacity)}，剩余 ${num(stats.remaining)}。当前显示最近 100 条。`;
  const warningLabels = {
    journal_full: "证据账本已满，新请求无法留证。请先完成经验证的备份与容量处理。",
    journal_capacity_high: "证据账本已使用至少 80%，请安排备份与容量处理。",
    placements_without_active_credentials: "部分投放位置已无可用凭据，相关材料无法完成后续验活。",
    credentials_expiring_soon: "部分凭据将在 7 天内到期，请安排场景更新与路径自测。",
    credential_configuration_unavailable: "未读取到凭据配置，无法判断投放材料是否仍有效。"
  };
  for (const warning of data.warnings || []) if (warningLabels[warning]) aiWarnings.append(node("p", warningLabels[warning]));
  if (data.credentials) {
    const c = data.credentials;
    aiScenario.append(node("p", `配置凭据：可用 ${num(c.active)} / 到期 ${num(c.expired)} / 撤销 ${num(c.revoked)}；无可用凭据的投放位置 ${num(c.uncovered_placements)}。`));
    aiScenario.append(node("p", "以上状态依据配置文件计算；网关生效版本和实际路径仍需端到端自测确认。", "muted"));
    for (const p of c.placements) aiScenario.append(node("p", `${p.placement_id} · 可用 ${num(p.active)} · ${p.next_expiry ? `最近到期 ${new Date(p.next_expiry).toLocaleString("zh-CN")}` : '无可用凭据'}`));
  }
  if (data.scenario) {
    const scene = data.scenario;
    aiScenario.append(node("p", `${scene.project_name} · 版本 ${scene.revision} · ${scene.model_id}`));
    for (const placement of scene.placements) aiScenario.append(node("p", `${placement.role_id} → ${placement.path} · ${placement.id}`));
  }
  for (const event of data.items) {
    const row = node("tr"), identity = node("td"), operation = node("td"), evidence = node("td");
    identity.append(node("strong", event.placement_id), node("small", event.credential_id));
    operation.append(node("strong", event.operation === "credential_validated" ? "凭据验证" : "提交推理请求"), node("small", event.request_model || "模型列表"));
    operation.append(node("small", `${event.outcome === 'accepted' ? '已记录' : event.outcome === 'model_not_found' ? '模型不存在' : event.outcome}${event.stream ? ' · 流式请求' : ''}`));
    evidence.append(actionButton("核查证据", async () => {
      clearAIDecoyEvidence();
      const requestGeneration = aiGeneration, requestToken = state.token;
      try {
        const detail = await json(`/api/v1/ai-decoy/events/${encodeURIComponent(event.event_id)}/evidence`, {method:"POST",body:"{}"});
        if (requestGeneration !== aiGeneration || requestToken !== state.token || state.tab !== "aidecoy" || document.hidden) return;
        aiEvidence.textContent = JSON.stringify(detail, null, 2); aiEvidence.hidden = false;
      } catch (error) { if (requestGeneration === aiGeneration && requestToken === state.token && state.tab === "aidecoy" && !document.hidden) notify(error.message, true); }
    }));
    row.append(node("td", new Date(event.occurred_at).toLocaleString("zh-CN")), identity, operation, node("td", `${event.message_count} / ${event.tool_count} / ${event.tool_call_count}`), evidence);
    aiRows.append(row);
  }
}
document.querySelector('[data-tab="aidecoy"]').addEventListener("click", () => loadAIDecoy().catch(e => notify(e.message, true)));
$("refresh").addEventListener("click", () => { if (state.tab === "aidecoy") loadAIDecoy().catch(e => notify(e.message,true)); });
function clearAIDecoy() { clearAIDecoyEvidence(); aiRows.replaceChildren(); aiScenario.replaceChildren(); aiWarnings.replaceChildren(); aiStatus.textContent="等待读取部署状态。"; }
$("logout").addEventListener("click", clearAIDecoy);
document.querySelectorAll('.nav-button').forEach(button => button.addEventListener('click', () => { if (button.dataset.tab !== 'aidecoy') clearAIDecoyEvidence(); }));
document.addEventListener("visibilitychange", () => { if (document.hidden) clearAIDecoyEvidence(); });
window.addEventListener("pagehide", clearAIDecoyEvidence);
