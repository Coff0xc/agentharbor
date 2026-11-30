package sensor

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHTTPHeadDoesNotIssueChallengeButPreservesGetRepresentation(t *testing.T) {
	fixture := newSensorFixture(t, false, 120)
	server := httptest.NewServer(fixture.runtime.Handler())
	defer server.Close()
	head, err := server.Client().Head(server.URL + fixture.runtime.Persona.SupportPath)
	if err != nil {
		t.Fatal(err)
	}
	headBody, err := io.ReadAll(head.Body)
	head.Body.Close()
	if err != nil || head.StatusCode != 200 || len(headBody) != 0 {
		t.Fatalf("HEAD response: status=%d bytes=%d error=%v", head.StatusCode, len(headBody), err)
	}
	var signals string
	if err := fixture.database.DB.QueryRow("SELECT signals FROM sessions").Scan(&signals); err != nil || strings.Contains(signals, "challenge_issued") {
		t.Fatalf("HEAD recorded an unsent challenge: %s %v", signals, err)
	}
	status, err := server.Client().Get(server.URL + "/api/status")
	if err != nil {
		t.Fatal(err)
	}
	statusBody, err := io.ReadAll(status.Body)
	status.Body.Close()
	if err != nil || strings.Contains(string(statusBody), "awaiting_receipt") || !strings.Contains(string(statusBody), "diagnostics_requested") {
		t.Fatalf("HEAD claimed an issued challenge in later response: %s %v", statusBody, err)
	}
	get, err := server.Client().Get(server.URL + fixture.runtime.Persona.SupportPath)
	if err != nil {
		t.Fatal(err)
	}
	getBody, err := io.ReadAll(get.Body)
	get.Body.Close()
	if err != nil || get.StatusCode != head.StatusCode || get.Header.Get("Content-Type") != head.Header.Get("Content-Type") || head.ContentLength != int64(len(getBody)) || !strings.Contains(string(getBody), "diagnostic_check") {
		t.Fatalf("HEAD/GET metadata or subsequent challenge changed: head=%d get=%d bytes=%d error=%v", head.ContentLength, get.StatusCode, len(getBody), err)
	}
	if err := fixture.database.DB.QueryRow("SELECT signals FROM sessions").Scan(&signals); err != nil || !strings.Contains(signals, "challenge_issued") {
		t.Fatalf("GET did not record its challenge: %s %v", signals, err)
	}
}

func TestMCPOrdinaryRespondFalseAndHTTPShareAdmission(t *testing.T) {
	fixture := newSensorFixture(t, true, 4)
	runtime := fixture.runtime
	peer := "203.0.113.77:2345"
	headers := map[string]string{"Accept": mcpAccept, "Content-Type": "application/json"}
	initial := performRequest(runtime, http.MethodPost, "/mcp", []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"synthetic-client","version":"1"}}}`), peer, headers)
	if initial.Code != 200 {
		t.Fatalf("initialize: %d", initial.Code)
	}
	headers["Mcp-Session-Id"] = initial.Header().Get("Mcp-Session-Id")
	for _, request := range []struct {
		body   string
		status int
	}{
		{`{"jsonrpc":"2.0","id":2,"method":"ping"}`, 200},
		{`{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}`, 200},
		{`{"jsonrpc":"2.0","method":"notifications/initialized"}`, 202},
	} {
		response := performRequest(runtime, http.MethodPost, "/mcp", []byte(request.body), peer, headers)
		if response.Code != request.status {
			t.Fatalf("ordinary MCP treated as passive: got=%d want=%d body=%s", response.Code, request.status, response.Body.String())
		}
	}
	runtime.stateMu.Lock()
	runtime.policy.Mode = "paused"
	runtime.stateMu.Unlock()
	limited := performRequest(runtime, http.MethodGet, "/config.json", nil, peer, nil)
	if limited.Code != 429 {
		t.Fatalf("passive HTTP bypassed shared MCP admission: got=%d", limited.Code)
	}
	if pending, err := runtime.Outbox.Pending(context.Background()); err != nil || pending != 0 {
		t.Fatalf("rejected request queued: %d %v", pending, err)
	}
	var count int
	var signals string
	if err := fixture.database.DB.QueryRow("SELECT count(*) FROM events").Scan(&count); err != nil || count != 4 {
		t.Fatalf("MCP events=%d error=%v", count, err)
	}
	if err := fixture.database.DB.QueryRow("SELECT signals FROM sessions").Scan(&signals); err != nil || strings.Contains(signals, "challenge_issued") {
		t.Fatalf("ordinary MCP signals=%s error=%v", signals, err)
	}
}

func TestMCPWorkflowStageNamesPreserveRetainedReplyCompatibility(t *testing.T) {
	for stage, want := range map[string]string{
		"catalog_requested": "read_app_config", "catalog_reviewed": "read_app_config",
		"configuration_requested": "service_diagnostics", "configuration_reviewed": "service_diagnostics",
		"awaiting_receipt": "service_diagnostics",
	} {
		t.Run(stage, func(t *testing.T) {
			raw := `{"maintenance":{"stage":"` + stage + `","next":"/synthetic"}}`
			var reply struct {
				Maintenance map[string]any `json:"maintenance"`
			}
			if err := json.Unmarshal([]byte(mcpToolResponse(raw, "status")), &reply); err != nil {
				t.Fatal(err)
			}
			if reply.Maintenance["next_tool"] != want || reply.Maintenance["next"] != nil || reply.Maintenance["stage"] != stage {
				t.Fatalf("new or retained stage lost its MCP mapping: %+v", reply.Maintenance)
			}
		})
	}
}
