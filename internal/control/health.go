package control

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Coff0xc/agentharbor/internal/api"

	"github.com/google/uuid"
)

type TerminalMetrics struct {
	Connections int64 `json:"connections"`
	Commands    int64 `json:"commands"`
	Rejected    int64 `json:"rejected"`
	Errors      int64 `json:"errors"`
}

func (value TerminalMetrics) valid() bool {
	return value.Connections >= 0 && value.Connections <= 1024 && value.Commands >= 0 &&
		value.Rejected >= 0 && value.Errors >= 0
}

func (value *Server) health(writer http.ResponseWriter, _ *http.Request) {
	api.JSON(writer, http.StatusOK, map[string]string{"status": "ok"})
}

func (value *Server) ready(writer http.ResponseWriter, request *http.Request) {
	ctx, cancel := context.WithTimeout(request.Context(), 2*time.Second)
	defer cancel()
	var one int
	if err := value.Store.DB.QueryRowContext(ctx, "SELECT 1").Scan(&one); err != nil || one != 1 {
		api.Error(writer, http.StatusServiceUnavailable, "storage_unavailable")
		return
	}
	free, err := diskFreeBytes(value.Config.StateDir)
	if err != nil {
		api.Error(writer, http.StatusServiceUnavailable, "storage_unavailable")
		return
	}
	if free < int64(value.Config.MinimumDiskMB)*1024*1024 {
		api.Error(writer, http.StatusServiceUnavailable, "disk_pressure")
		return
	}
	api.JSON(writer, http.StatusOK, map[string]string{"status": "ready"})
}

func (value *Server) metrics(writer http.ResponseWriter, request *http.Request) {
	overview, err := value.Store.Overview(request.Context())
	if err != nil {
		value.storageError(writer, err)
		return
	}
	registered, err := value.Registry.List(request.Context())
	if err != nil {
		value.storageError(writer, err)
		return
	}
	counters := overview["counters"].(map[string]int)
	var agentEvents int
	if err := value.Store.DB.QueryRowContext(request.Context(), "SELECT COUNT(*) FROM agent_events").Scan(&agentEvents); err != nil {
		value.storageError(writer, err)
		return
	}
	lifecycleUsage := map[string]int{}
	lifecycleTotal := 0
	rows, err := value.Store.DB.QueryContext(request.Context(), `SELECT c.node_id,COUNT(*) FROM ssh_lifecycle l
 JOIN ssh_connections c ON c.id=l.connection_id GROUP BY c.node_id`)
	if err != nil {
		value.storageError(writer, err)
		return
	}
	for rows.Next() {
		var nodeID string
		var count int
		if err := rows.Scan(&nodeID, &count); err != nil {
			rows.Close()
			value.storageError(writer, err)
			return
		}
		lifecycleUsage[nodeID] = count
		lifecycleTotal += count
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		value.storageError(writer, err)
		return
	}
	if err := rows.Close(); err != nil {
		value.storageError(writer, err)
		return
	}
	lifecycleRemaining := max(0, value.Config.SSHLifecycleMaxEvents-lifecycleTotal)
	lines := []string{
		"# HELP agentharbor_interactions_retained Retained session interaction count.",
		"# TYPE agentharbor_interactions_retained gauge",
		"agentharbor_interactions_retained " + strconv.Itoa(counters["interactions"]),
		"# TYPE agentharbor_sessions_retained gauge",
		"agentharbor_sessions_retained " + strconv.Itoa(counters["sessions"]),
		"# HELP agentharbor_agent_events_retained Retained internal Agent event count.",
		"# TYPE agentharbor_agent_events_retained gauge",
		"agentharbor_agent_events_retained " + strconv.Itoa(agentEvents),
		"# TYPE agentharbor_auth_failures_total counter",
		"agentharbor_auth_failures_total " + strconv.FormatUint(value.authFailed.Load(), 10),
		"# TYPE agentharbor_storage_failures_total counter",
		"agentharbor_storage_failures_total " + strconv.FormatUint(value.ingestFail.Load(), 10),
		"# TYPE agentharbor_requests_total counter",
		"agentharbor_requests_total " + strconv.FormatUint(value.requests.Load(), 10),
		"# TYPE agentharbor_rate_limited_total counter",
		"agentharbor_rate_limited_total " + strconv.FormatUint(value.throttled.Load(), 10),
		"# TYPE agentharbor_ssh_lifecycle_capacity_refusals_total counter",
		"agentharbor_ssh_lifecycle_capacity_refusals_total " + strconv.FormatUint(value.lifecycleCapacity.Load(), 10),
		"# HELP agentharbor_ssh_lifecycle_capacity Maximum retained lifecycle stage events, independent of ordinary events.",
		"# TYPE agentharbor_ssh_lifecycle_capacity gauge",
		"agentharbor_ssh_lifecycle_capacity " + strconv.Itoa(value.Config.SSHLifecycleMaxEvents),
		"# TYPE agentharbor_ssh_lifecycle_retained gauge",
		"agentharbor_ssh_lifecycle_retained " + strconv.Itoa(lifecycleTotal),
		"# TYPE agentharbor_ssh_lifecycle_remaining gauge",
		"agentharbor_ssh_lifecycle_remaining " + strconv.Itoa(lifecycleRemaining),
		"# TYPE agentharbor_node_ssh_lifecycle_capacity gauge",
		"# TYPE agentharbor_node_ssh_lifecycle_retained gauge",
		"# HELP agentharbor_node_ssh_lifecycle_remaining Available stage events limited by both the node and global capacities.",
		"# TYPE agentharbor_node_ssh_lifecycle_remaining gauge",
		"# TYPE agentharbor_llm_calls_today gauge",
		"agentharbor_llm_calls_today " + strconv.Itoa(overview["llm_calls_today"].(int)),
		"# TYPE agentharbor_nodes_registered gauge",
		"agentharbor_nodes_registered " + strconv.Itoa(len(registered)),
		"# TYPE agentharbor_node_online gauge",
		"# TYPE agentharbor_node_pending gauge",
	}
	notificationCounts, err := value.Notifications.Metrics(request.Context())
	if err != nil {
		value.storageError(writer, err)
		return
	}
	lines = append(lines, "# TYPE agentharbor_notification_deliveries gauge")
	for _, status := range []string{"pending", "sending", "delivered", "dead_letter", "canceled", "replay_approval", "retraction_pending", "retracted", "retraction_failed"} {
		lines = append(lines, fmt.Sprintf("agentharbor_notification_deliveries{status=%q} %d", status, notificationCounts[status]))
	}
	now := time.Now()
	for _, item := range registered {
		nodeID, _ := item["id"].(string)
		online, _ := item["online"].(bool)
		pending, _ := item["pending"].(int)
		lines = append(lines,
			fmt.Sprintf("agentharbor_node_online{node=%q} %d", nodeID, boolMetric(online)),
			fmt.Sprintf("agentharbor_node_pending{node=%q} %d", nodeID, pending),
			fmt.Sprintf("agentharbor_node_ssh_lifecycle_capacity{node=%q} %d", nodeID, value.Config.SSHLifecycleMaxEventsPerNode),
			fmt.Sprintf("agentharbor_node_ssh_lifecycle_retained{node=%q} %d", nodeID, lifecycleUsage[nodeID]),
			fmt.Sprintf("agentharbor_node_ssh_lifecycle_remaining{node=%q} %d", nodeID,
				min(lifecycleRemaining, max(0, value.Config.SSHLifecycleMaxEventsPerNode-lifecycleUsage[nodeID]))))
		value.terminalMu.Lock()
		sample, found := value.terminals[nodeID+"-ssh"]
		value.terminalMu.Unlock()
		if found && now.Sub(sample.seen) < 90*time.Second {
			lines = append(lines,
				fmt.Sprintf("agentharbor_ssh_connections_reported{node=%q} %d", nodeID, sample.metrics.Connections),
				fmt.Sprintf("agentharbor_ssh_commands_reported{node=%q} %d", nodeID, sample.metrics.Commands),
				fmt.Sprintf("agentharbor_ssh_rejected_reported{node=%q} %d", nodeID, sample.metrics.Rejected),
				fmt.Sprintf("agentharbor_ssh_errors_reported{node=%q} %d", nodeID, sample.metrics.Errors))
		}
	}
	writer.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write([]byte(strings.Join(lines, "\n") + "\n"))
}

func boolMetric(value bool) int {
	if value {
		return 1
	}
	return 0
}

func validUUID(raw string) bool {
	_, err := uuid.Parse(raw)
	return err == nil
}
