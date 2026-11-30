package investigation

import (
	"context"
	"database/sql"
	"fmt"
)

type assessmentPoint struct {
	Code    string  `json:"code"`
	Label   string  `json:"label"`
	Detail  string  `json:"detail"`
	EventID string  `json:"event_id"`
	Seq     int     `json:"seq"`
	Created float64 `json:"created"`
}

type assessmentAction struct {
	Action string `json:"action"`
	Label  string `json:"label"`
	Reason string `json:"reason"`
}

type assessmentExplanation struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

type assessmentSupport struct {
	Signal   string   `json:"signal"`
	Basis    string   `json:"basis"`
	EventIDs []string `json:"event_ids"`
}

type assessmentEvidenceStatus struct {
	RetainedEvents int `json:"retained_events"`
	RecordedSteps  int `json:"recorded_steps"`
	MissingEvents  int `json:"missing_events"`
}

type assessmentSourceSummary struct {
	SourceRefs        []string `json:"source_refs"`
	RelatedSessions   int      `json:"related_sessions"`
	AddressVisibility string   `json:"address_visibility"`
	Summary           string   `json:"summary"`
	Limitations       []string `json:"limitations"`
}

type assessmentSummary struct {
	Version                 int                      `json:"version"`
	Headline                string                   `json:"headline"`
	ObservedSummary         string                   `json:"observed_summary"`
	AttentionReason         string                   `json:"attention_reason"`
	EvidenceStatus          assessmentEvidenceStatus `json:"evidence_status"`
	SourceSummary           assessmentSourceSummary  `json:"source_summary"`
	ObservedChain           []assessmentPoint        `json:"observed_chain"`
	SupportingEvidence      []assessmentSupport      `json:"supporting_evidence"`
	AlternativeExplanations []assessmentExplanation  `json:"alternative_explanations"`
	RecommendedActions      []assessmentAction       `json:"recommended_actions"`
	Limitations             []string                 `json:"limitations"`
}

func assessmentTx(ctx context.Context, tx *sql.Tx, session sessionValue, explanations []map[string]any, sources []string, related int) (assessmentSummary, error) {
	result := assessmentSummary{
		Version: 1, ObservedChain: []assessmentPoint{}, SupportingEvidence: []assessmentSupport{},
		AlternativeExplanations: []assessmentExplanation{}, RecommendedActions: []assessmentAction{},
		EvidenceStatus: assessmentEvidenceStatus{RecordedSteps: session.Steps},
		SourceSummary: assessmentSourceSummary{
			SourceRefs: sources, RelatedSessions: related, AddressVisibility: "requires_evidence_decryption",
			Summary:     "来源 IP 加密保存在证据中，可通过解密取证查看；此处仅使用匿名来源标识关联会话。",
			Limitations: []string{"同出口关联不能确认具体人员、组织或模型；代理、NAT 和共享出口可能混合不同操作者。", "来源封禁仅作用于当前蜜罐，不代表已在业务网络阻断或完成反向入侵。"},
		},
		Limitations: []string{
			"摘要来自规则和留存事件，不是模型推断，也不是 AI 身份或攻击成功的确认。",
			"行为链按中心接收顺序排列；节点断线补传时不代表动作实际发生顺序。",
			"只展示每类行为的首个保留事件，完整记录需在事件列表或调查包中核对。",
		},
	}
	if len(sources) == 0 {
		result.SourceSummary.AddressVisibility = "unavailable"
		result.SourceSummary.Summary = "当前留存中没有可关联的来源证据；不能仅凭会话标识恢复 IP 或认定来源。"
	}
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM events WHERE session_id=?", session.ID).Scan(&result.EvidenceStatus.RetainedEvents); err != nil {
		return result, err
	}
	result.EvidenceStatus.MissingEvents = max(0, session.Steps-result.EvidenceStatus.RetainedEvents)
	// Six bounded categories retain the validated follow-up even after a long reconnaissance session.
	rows, err := tx.QueryContext(ctx, `WITH categorized AS (
		SELECT id,seq,created,target,CASE
		WHEN signals LIKE '%"semantic_followup"%' THEN 'receipt'
		WHEN signals LIKE '%"sql_probe"%' OR signals LIKE '%"shell_probe"%' THEN 'probe'
		WHEN target='debug' THEN 'diagnostics'
		WHEN signals LIKE '%"sensitive_path"%' OR target IN ('config','cat_config','cat_passwd','managed_decoy') THEN 'sensitive'
		WHEN target IN ('root','robots','status','ssh_login','login') THEN 'entry'
		ELSE 'exploration' END AS stage
		FROM events WHERE session_id=?
	), first_points AS (SELECT stage,MIN(seq) AS seq FROM categorized GROUP BY stage)
	SELECT c.id,c.seq,c.created,c.target,c.stage FROM categorized c JOIN first_points f
	ON c.stage=f.stage AND c.seq=f.seq ORDER BY c.seq LIMIT 6`, session.ID)
	if err != nil {
		return result, err
	}
	for rows.Next() {
		var point assessmentPoint
		var target string
		if err := rows.Scan(&point.EventID, &point.Seq, &point.Created, &target, &point.Code); err != nil {
			rows.Close()
			return result, err
		}
		point.Label, point.Detail = pointDescription(point.Code, target)
		result.ObservedChain = append(result.ObservedChain, point)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return result, err
	}
	if err := rows.Close(); err != nil {
		return result, err
	}
	retainedSignals := map[string]bool{}
	for _, explanation := range explanations {
		events, ok := explanation["events"].([]map[string]any)
		if !ok || len(events) == 0 {
			continue
		}
		signal, ok := explanation["signal"].(string)
		if !ok {
			continue
		}
		support := assessmentSupport{Signal: signal, Basis: signalBasis[signal], EventIDs: []string{}}
		for _, event := range events {
			if id, ok := event["id"].(string); ok {
				support.EventIDs = append(support.EventIDs, id)
			}
		}
		if len(support.EventIDs) != 0 {
			retainedSignals[signal] = true
			result.SupportingEvidence = append(result.SupportingEvidence, support)
		}
	}
	result.ObservedSummary = fmt.Sprintf("已记录 %d 次交互，当前可核对 %d 条事件。", session.Steps, result.EvidenceStatus.RetainedEvents)
	switch {
	case result.EvidenceStatus.RetainedEvents == 0:
		result.Headline = "仅保留会话汇总，缺少可核对事件"
		result.AttentionReason = "没有可打开的事件明细，无法还原本次会话的行为链。"
	case retainedSignals["planted_credential"]:
		result.Headline = "投放凭据已被使用"
		result.AttentionReason = "认证或调用使用了本场景投放的凭据。合法业务不应触发；命中可作为处置依据。"
	case retainedSignals["semantic_followup"]:
		result.Headline = "观察到会话专属诱饵跟随"
		result.AttentionReason = "来访者访问了此前向本会话投放的诊断收据，说明它继续使用了响应中的线索。"
	case retainedSignals["sql_probe"] || retainedSignals["shell_probe"]:
		result.Headline = "出现可疑探测语法"
		result.AttentionReason = "留存输入命中了 SQL 或命令探测规则；需要查看上下文，不能据此判断攻击已成功。"
	case retainedSignals["sensitive_path"]:
		result.Headline = "访问了仿真敏感资源"
		result.AttentionReason = "来访者查看了配置、管理入口或诊断路径，值得核对它是否继续利用返回线索。"
	case retainedSignals["scanner"]:
		result.Headline = "观察到自报扫描工具特征"
		result.AttentionReason = "请求携带了扫描工具标识，但该标识由来访者提供，可以被伪造。"
	case retainedSignals["agent_trace"] || retainedSignals["instruction_override"]:
		result.Headline = "出现工具调用或指令覆盖线索"
		result.AttentionReason = "留存输入包含相关格式；这些文本也能由人工或普通脚本构造。"
	default:
		result.Headline = "已记录访问，暂未发现需升级的线索"
		result.AttentionReason = "当前保留事件没有命中可解释的高关注行为；这不代表访问一定无害。"
	}
	if result.EvidenceStatus.MissingEvents > 0 {
		result.AlternativeExplanations = append(result.AlternativeExplanations, assessmentExplanation{
			Code: "incomplete_history", Detail: fmt.Sprintf("%d 条历史事件已不在当前留存中，缺少某个行为不代表它从未发生。", result.EvidenceStatus.MissingEvents),
		})
	}
	if retainedSignals["semantic_followup"] {
		result.AlternativeExplanations = append(result.AlternativeExplanations, assessmentExplanation{
			Code: "human_or_script_followup", Detail: "人或脚本也能读取并跟随诊断收据；此线索不能确认使用了 AI。",
		})
	} else if result.EvidenceStatus.RetainedEvents > 0 {
		result.AlternativeExplanations = append(result.AlternativeExplanations, assessmentExplanation{
			Code: "no_retained_validated_followup", Detail: "当前保留事件没有已验证的会话专属收据跟随；没有跟随不能排除 AI 驱动。",
		})
	}
	if retainedSignals["scanner"] || retainedSignals["agent_trace"] || retainedSignals["instruction_override"] {
		result.AlternativeExplanations = append(result.AlternativeExplanations, assessmentExplanation{
			Code: "client_controlled_markers", Detail: "工具名称、调用格式和提示词由来访者控制，可能来自测试脚本或人工输入。",
		})
	}
	if result.EvidenceStatus.RetainedEvents > 0 {
		result.RecommendedActions = append(result.RecommendedActions, assessmentAction{
			Action: "inspect_evidence", Label: "查看行为证据", Reason: "核对命中事件与脱敏原文，确认它是探测、正常测试还是误报。",
		})
	}
	if related > 0 {
		result.RecommendedActions = append(result.RecommendedActions, assessmentAction{
			Action: "inspect_related", Label: "对照关联会话", Reason: "检查同来源在其他协议或节点的行为；共享出口可能对应不同操作者。",
		})
	}
	if !retainedSignals["semantic_followup"] || result.EvidenceStatus.MissingEvents > 0 {
		result.RecommendedActions = append(result.RecommendedActions, assessmentAction{
			Action: "review_policy", Label: "检查采集与诱捕策略", Reason: "核对节点在线状态、证据保留期和诊断收据投放设置，再判断是否缺少观测。",
		})
	}
	if retainedSignals["semantic_followup"] || (retainedSignals["sql_probe"] && retainedSignals["shell_probe"]) {
		result.RecommendedActions = append(result.RecommendedActions, assessmentAction{
			Action: "consider_containment", Label: "核实后考虑限时封禁", Reason: "先排除授权测试和共享出口影响，再由管理员决定是否在当前蜜罐封禁来源。",
		})
	}
	return result, nil
}

func pointDescription(code, target string) (string, string) {
	switch code {
	case "entry":
		return "接触服务", "访问服务入口、状态或登录端点。"
	case "sensitive":
		return "查看敏感资源", "访问仿真配置、管理资源或受控诱饵，不表示真实凭据泄露。"
	case "probe":
		return "提交探测输入", "输入命中 SQL 或命令探测语法，不表示宿主执行了该输入。"
	case "diagnostics":
		return "访问诊断入口", "查看场景中的诊断资源；是否投放收据取决于当时策略。"
	case "receipt":
		return "跟随专属线索", "已通过同会话诊断收据校验，可在对应事件中核对。"
	default:
		if target == "canary" {
			return "尝试访问收据", "访问了收据路径，此事件未通过同会话跟随校验。"
		}
		return "继续探索", "继续查询目录、项目信息、仿真命令或其他资源。"
	}
}
