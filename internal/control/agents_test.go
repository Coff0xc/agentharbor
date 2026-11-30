package control

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/agentgateway"
	"github.com/Coff0xc/agentharbor/internal/config"
	"github.com/Coff0xc/agentharbor/internal/fernet"
	"github.com/Coff0xc/agentharbor/internal/insider"
	"github.com/Coff0xc/agentharbor/internal/nodes"

	"github.com/google/uuid"
)

type controlFixture struct {
	server *Server
	config config.Config
	admin  string
	node   string
}

func TestAgentRetentionPrunesExpiredEvidenceAndPreservesAudit(t *testing.T) {
	fixture := newControlFixture(t)
	ids := []string{uuid.NewString(), uuid.NewString()}
	for _, id := range ids {
		action := insider.Action{EventID: id, AgentID: "retention-agent", Principal: "svc", Action: "read", Resource: "/srv/app", ObservedAt: float64(time.Now().UnixNano()) / 1e9}
		response := fixture.request(t, http.MethodPost, "/internal/v1/agent-actions", fixture.node, action)
		if response.Code != http.StatusAccepted {
			t.Fatalf("agent event: %d %s", response.Code, response.Body.String())
		}
	}
	if _, err := fixture.server.Store.DB.Exec("UPDATE agent_events SET created=? WHERE id=?", float64(time.Now().Add(-8*24*time.Hour).UnixNano())/1e9, ids[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.server.Store.Prune(context.Background(), 7); err != nil {
		t.Fatal(err)
	}
	for index, id := range ids {
		_, found, err := fixture.server.Store.AgentEvent(context.Background(), id)
		if err != nil || found != (index == 1) {
			t.Fatalf("retained agent event %d: found=%v err=%v", index, found, err)
		}
	}
	entries, err := fixture.server.Store.AuditEntries(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 || entries[0]["action"] != "retention_pruned" {
		t.Fatal("agent-only retention was not audited")
	}
	if ok, err := fixture.server.Store.VerifyAudit(context.Background()); err != nil || !ok {
		t.Fatalf("audit chain changed: %v", err)
	}
}

func TestAgentCapacityPreservesRetryAndRecoversAfterPrune(t *testing.T) {
	fixture := newControlFixture(t)
	fixture.server.Config.MaxEvents = 2
	first := insider.Action{EventID: uuid.NewString(), AgentID: "capacity-agent", Principal: "svc", Action: "read", Resource: "/srv/app", ObservedAt: float64(time.Now().UnixNano()) / 1e9}
	second := first
	second.EventID = uuid.NewString()
	for _, action := range []insider.Action{first, second, first} {
		response := fixture.request(t, http.MethodPost, "/internal/v1/agent-actions", fixture.node, action)
		if response.Code != http.StatusAccepted {
			t.Fatalf("initial or idempotent event rejected: %d %s", response.Code, response.Body.String())
		}
	}
	third := first
	third.EventID = uuid.NewString()
	response := fixture.request(t, http.MethodPost, "/internal/v1/agent-actions", fixture.node, third)
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), "capacity_reached") {
		t.Fatalf("capacity bypassed: %d %s", response.Code, response.Body.String())
	}
	if _, err := fixture.server.Store.DB.Exec("UPDATE agent_events SET created=? WHERE id=?", float64(time.Now().Add(-8*24*time.Hour).UnixNano())/1e9, first.EventID); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.server.Store.Prune(context.Background(), 7); err != nil {
		t.Fatal(err)
	}
	response = fixture.request(t, http.MethodPost, "/internal/v1/agent-actions", fixture.node, third)
	if response.Code != http.StatusAccepted {
		t.Fatalf("capacity did not recover: %d %s", response.Code, response.Body.String())
	}
}

func newControlFixture(t *testing.T) *controlFixture {
	t.Helper()
	cfg := config.Defaults()
	cfg.StateDir = filepath.Join(t.TempDir(), "state")
	cfg.AdminToken = strings.Repeat("a", 48)
	cfg.SensorToken = strings.Repeat("s", 48)
	cfg.PrivacyKey = strings.Repeat("p", 48)
	cfg.AuditKey = strings.Repeat("u", 48)
	cfg.AllowLegacy = false
	server, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	created, err := server.Registry.Create(context.Background(), nodes.CreateInput{
		ID: "edge-01", Label: "Edge fixture", ControlURL: "https://hub.example",
	})
	if err != nil {
		server.Close()
		t.Fatal(err)
	}
	deployment, ok := created["deployment_env"].(string)
	if !ok {
		server.Close()
		t.Fatal("deployment environment missing")
	}
	token := ""
	for _, line := range strings.Split(deployment, "\n") {
		if value, found := strings.CutPrefix(line, "TRAP_SENSOR_TOKEN="); found {
			token = value
			break
		}
	}
	if token == "" {
		server.Close()
		t.Fatal("node token missing")
	}
	fixture := &controlFixture{server: server, config: cfg, admin: cfg.AdminToken, node: token}
	t.Cleanup(func() { _ = server.Close() })
	return fixture
}

func (value *controlFixture) request(t *testing.T, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var raw []byte
	var err error
	if body != nil {
		raw, err = json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
	}
	request := httptest.NewRequest(method, path, bytes.NewReader(raw))
	request.RemoteAddr = "127.0.0.1:43210"
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	value.server.Handler.ServeHTTP(response, request)
	return response
}

func TestAgentDecoyBaselineAndEvidence(t *testing.T) {
	fixture := newControlFixture(t)
	baseline := map[string]any{
		"node_id": "edge-01", "expected_version": 0, "allowed_actions": []string{"read"},
		"resource_prefixes": []string{"/srv/app"}, "decoy_prefixes": []string{"/vault"},
		"max_actions_per_10m": 10,
	}
	response := fixture.request(t, http.MethodPut, "/api/v1/agent-baselines/codex-ci", fixture.admin, baseline)
	if response.Code != http.StatusOK {
		t.Fatalf("baseline returned %d %s", response.Code, response.Body.String())
	}
	action := insider.Action{
		EventID: "1386e369-9e8d-452a-87ed-b29d450b155d", AgentID: "codex-ci",
		Principal: "svc-ci", Action: "read", Resource: "/vault/prod/admin",
		Purpose: "validate deployment", ObservedAt: float64(time.Now().UnixNano()) / 1e9,
	}
	response = fixture.request(t, http.MethodPost, "/internal/v1/agent-actions", fixture.node, action)
	if response.Code != http.StatusAccepted || !strings.Contains(response.Body.String(), `"pause_recommended":true`) {
		t.Fatalf("action returned %d %s", response.Code, response.Body.String())
	}
	response = fixture.request(t, http.MethodGet, "/api/v1/agent-events?decision=contain_recommended", fixture.admin, nil)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"decoy":true`) {
		t.Fatalf("agent event list returned %d %s", response.Code, response.Body.String())
	}
	response = fixture.request(t, http.MethodPost, "/api/v1/agent-events/"+action.EventID+"/evidence", fixture.admin, nil)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "decoy_resource_accessed") {
		t.Fatalf("agent evidence returned %d %s", response.Code, response.Body.String())
	}
}

func TestAgentIngressRequiresRegisteredNodeAndIdempotency(t *testing.T) {
	fixture := newControlFixture(t)
	action := insider.Action{
		EventID: "2386e369-9e8d-452a-87ed-b29d450b155d", AgentID: "agent-1",
		Principal: "svc", Action: "read", Resource: "/srv/app", ObservedAt: float64(time.Now().UnixNano()) / 1e9,
	}
	response := fixture.request(t, http.MethodPost, "/internal/v1/agent-actions", fixture.admin, action)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("administrator token was accepted as a node identity: %d", response.Code)
	}
	response = fixture.request(t, http.MethodPost, "/internal/v1/agent-actions", fixture.node, action)
	if response.Code != http.StatusAccepted {
		t.Fatalf("first action returned %d %s", response.Code, response.Body.String())
	}
	response = fixture.request(t, http.MethodPost, "/internal/v1/agent-actions", fixture.node, action)
	if response.Code != http.StatusAccepted || !strings.Contains(response.Body.String(), `"duplicate":true`) {
		t.Fatalf("idempotent retry returned %d %s", response.Code, response.Body.String())
	}
	action.Action = "execute"
	response = fixture.request(t, http.MethodPost, "/internal/v1/agent-actions", fixture.node, action)
	if response.Code != http.StatusConflict {
		t.Fatalf("conflicting event identity returned %d %s", response.Code, response.Body.String())
	}
}

func TestAgentBaselineCanBeEditedByAnonymousReference(t *testing.T) {
	fixture := newControlFixture(t)
	agentID := "review-agent"
	baseline := map[string]any{
		"node_id": "edge-01", "expected_version": 0, "allowed_actions": []string{"read"},
		"resource_prefixes": []string{"/srv/app"}, "decoy_prefixes": []string{"/vault"},
		"max_actions_per_10m": 10,
	}
	response := fixture.request(t, http.MethodPut, "/api/v1/agent-baselines/"+agentID, fixture.admin, baseline)
	if response.Code != http.StatusOK {
		t.Fatalf("create baseline returned %d %s", response.Code, response.Body.String())
	}
	var created map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	agentRef, _ := created["agent_ref"].(string)
	if !validAgentRef(agentRef) {
		t.Fatalf("unexpected agent reference %q", agentRef)
	}
	baseline["expected_version"] = 1
	baseline["allowed_actions"] = []string{"read", "list"}
	response = fixture.request(t, http.MethodPut, "/api/v1/agent-baselines/refs/"+agentRef, fixture.admin, baseline)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"version":2`) {
		t.Fatalf("edit baseline by reference returned %d %s", response.Code, response.Body.String())
	}
	response = fixture.request(t, http.MethodPut, "/api/v1/agent-baselines/refs/not-a-reference", fixture.admin, baseline)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid reference returned %d", response.Code)
	}
}

func TestAgentActionRetainsQueuedSourceAndAcceptsRetentionWindow(t *testing.T) {
	fixture := newControlFixture(t)
	sourceRef := strings.Repeat("a", 24)
	action := insider.Action{
		EventID: "3386e369-9e8d-452a-87ed-b29d450b155d", AgentID: "agent-1",
		Principal: "svc", Action: "read", Resource: "/srv/app", SourceRef: sourceRef,
		ObservedAt: float64(time.Now().Add(-48*time.Hour).UnixNano()) / 1e9,
	}
	response := fixture.request(t, http.MethodPost, "/internal/v1/agent-actions", fixture.node, action)
	if response.Code != http.StatusAccepted {
		t.Fatalf("queued historical action returned %d %s", response.Code, response.Body.String())
	}
	response = fixture.request(t, http.MethodGet, "/api/v1/agent-events", fixture.admin, nil)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"source_ref":"`+sourceRef+`"`) {
		t.Fatalf("source reference was not retained: %d %s", response.Code, response.Body.String())
	}
	action.ObservedAt = float64(time.Now().Add(-8*24*time.Hour).UnixNano()) / 1e9
	response = fixture.request(t, http.MethodPost, "/internal/v1/agent-actions", fixture.node, action)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("action outside retention returned %d %s", response.Code, response.Body.String())
	}
	action.ObservedAt = float64(time.Now().UnixNano()) / 1e9
	action.SourceRef = strings.Repeat("b", 24)
	response = fixture.request(t, http.MethodPost, "/internal/v1/agent-actions", fixture.node, action)
	if response.Code != http.StatusConflict {
		t.Fatalf("changed source for same event returned %d %s", response.Code, response.Body.String())
	}
}

func TestAgentGatewayDeliversThroughRegisteredNodeIdentity(t *testing.T) {
	fixture := newControlFixture(t)
	baseline := map[string]any{
		"node_id": "edge-01", "expected_version": 0, "allowed_actions": []string{"read"},
		"resource_prefixes": []string{"/workspace"}, "decoy_prefixes": []string{"/workspace/security"},
		"max_actions_per_10m": 10,
	}
	response := fixture.request(t, http.MethodPut, "/api/v1/agent-baselines/integration-agent", fixture.admin, baseline)
	if response.Code != http.StatusOK {
		t.Fatalf("baseline returned %d %s", response.Code, response.Body.String())
	}
	center := httptest.NewServer(fixture.server.Handler)
	defer center.Close()
	cfg := fixture.config
	cfg.StateDir = filepath.Join(t.TempDir(), "agent")
	cfg.NodeID = "edge-01"
	cfg.SensorID = "edge-01-agent"
	cfg.SensorToken = fixture.node
	cfg.ControlURL = center.URL
	cfg.ControlAllowHTTP = true
	cfg.PersonaSeed = strings.Repeat("d", 64)
	cfg.EvidenceKey, _ = fernet.GenerateKey()
	gateway, err := agentgateway.New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer gateway.Close()
	request := httptest.NewRequest(http.MethodGet, "/workspace/security/reviews/q4", nil)
	request.RemoteAddr = "127.0.0.1:43120"
	request.Header.Set("X-Agent-Id", "integration-agent")
	request.Header.Set("X-Principal-Id", "ci-bot")
	request.Header.Set("X-Execution-Id", "5386e369-9e8d-452a-87ed-b29d450b155d")
	request.Header.Set("X-Agent-Purpose", "release review")
	recorder := httptest.NewRecorder()
	gateway.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("decoy returned %d %s", recorder.Code, recorder.Body.String())
	}
	if err := gateway.Synchronize(context.Background()); err != nil {
		t.Fatal(err)
	}
	response = fixture.request(t, http.MethodGet, "/api/v1/agent-events", fixture.admin, nil)
	if response.Code != http.StatusOK {
		t.Fatalf("event list returned %d %s", response.Code, response.Body.String())
	}
	var events struct {
		Items []struct {
			ID           string `json:"id"`
			ExecutionRef string `json:"execution_ref"`
			Decision     string `json:"decision"`
			Decoy        bool   `json:"decoy"`
		} `json:"items"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &events); err != nil {
		t.Fatal(err)
	}
	if len(events.Items) != 1 || !validUUID(events.Items[0].ID) || len(events.Items[0].ExecutionRef) != 32 || !events.Items[0].Decoy || events.Items[0].Decision == "" {
		t.Fatalf("unexpected delivered events: %+v", events.Items)
	}
}
