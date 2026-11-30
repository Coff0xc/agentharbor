package control

import (
	"context"

	"github.com/Coff0xc/agentharbor/internal/model"
)

type runtimeStatus struct {
	Nodes         []map[string]any   `json:"nodes"`
	NodeSummary   nodeRuntimeSummary `json:"node_summary"`
	Agent         agentRuntimeStatus `json:"agent"`
	Decoys        decoyRuntimeStatus `json:"decoys"`
	Notifications notificationStatus `json:"notifications"`
}

type nodeRuntimeSummary struct {
	Registered       int            `json:"registered"`
	Online           int            `json:"online"`
	Revoked          int            `json:"revoked"`
	Overrides        int            `json:"overrides"`
	Modes            map[string]int `json:"modes"`
	ChallengeNodes   int            `json:"challenge_nodes"`
	SamplePercentMin int            `json:"sample_percent_min"`
	SamplePercentMax int            `json:"sample_percent_max"`
}

type agentRuntimeStatus struct {
	GatewaySeenNodes   int     `json:"gateway_seen_nodes"`
	GatewayOnlineNodes int     `json:"gateway_online_nodes"`
	Pending            int     `json:"pending"`
	Baselines          int     `json:"baselines"`
	Actions            int     `json:"actions"`
	LastActionAt       float64 `json:"last_action_at"`
}

type decoyRuntimeStatus struct {
	HTTPActive       int `json:"http_active"`
	HTTPDiscoverable int `json:"http_discoverable"`
}

type notificationStatus struct {
	Connectors      int            `json:"connectors"`
	Active          int            `json:"active"`
	PendingApproval int            `json:"pending_approval"`
	Deliveries      map[string]int `json:"deliveries"`
}

func (value *Server) runtimeStatus(ctx context.Context) (runtimeStatus, error) {
	items, err := value.Registry.List(ctx)
	if err != nil {
		return runtimeStatus{}, err
	}
	result := runtimeStatus{
		Nodes: items,
		NodeSummary: nodeRuntimeSummary{Registered: len(items), Modes: map[string]int{
			"observe": 0, "adaptive": 0, "paused": 0,
		}},
	}
	for _, item := range items {
		if item["online"].(bool) {
			result.NodeSummary.Online++
		}
		for _, sensor := range item["sensors"].([]map[string]any) {
			if sensor["id"] == item["id"].(string)+"-agent" {
				result.Agent.GatewaySeenNodes++
				result.Agent.Pending += sensor["pending"].(int)
				if sensor["online"].(bool) {
					result.Agent.GatewayOnlineNodes++
				}
			}
		}
		if item["revoked"].(bool) {
			result.NodeSummary.Revoked++
			continue
		}
		if item["policy_override"].(bool) {
			result.NodeSummary.Overrides++
		}
		policy := item["effective_policy"].(model.Policy)
		result.NodeSummary.Modes[policy.Mode]++
		if policy.Mode == "adaptive" && policy.ChallengeEnabled && policy.SamplePercent > 0 {
			if result.NodeSummary.ChallengeNodes == 0 || policy.SamplePercent < result.NodeSummary.SamplePercentMin {
				result.NodeSummary.SamplePercentMin = policy.SamplePercent
			}
			result.NodeSummary.ChallengeNodes++
			result.NodeSummary.SamplePercentMax = max(result.NodeSummary.SamplePercentMax, policy.SamplePercent)
		}
	}
	err = value.Store.DB.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM agent_baselines),
		(SELECT COUNT(*) FROM agent_events),
		(SELECT COALESCE(MAX(created),0) FROM agent_events),
		(SELECT COUNT(*) FROM decoys d JOIN nodes n ON n.id=d.node_id WHERE d.transport='http' AND d.status='active' AND n.revoked=0),
		(SELECT COUNT(*) FROM decoys d JOIN nodes n ON n.id=d.node_id JOIN decoy_publications p ON p.decoy_id=d.id
		 WHERE d.transport='http' AND d.status='active' AND n.revoked=0 AND p.discoverable=1),
		(SELECT COUNT(*) FROM connectors),
		(SELECT COUNT(*) FROM connectors WHERE status='active'),
		(SELECT COUNT(*) FROM connectors WHERE status='pending_approval')`).Scan(
		&result.Agent.Baselines, &result.Agent.Actions, &result.Agent.LastActionAt,
		&result.Decoys.HTTPActive, &result.Decoys.HTTPDiscoverable,
		&result.Notifications.Connectors, &result.Notifications.Active, &result.Notifications.PendingApproval)
	if err != nil {
		return runtimeStatus{}, err
	}
	result.Notifications.Deliveries, err = value.Notifications.Metrics(ctx)
	return result, err
}
