package control

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/store"
)

func TestOverviewReportsRuntimeReadinessWithoutInferringActivity(t *testing.T) {
	f := newControlFixture(t)
	for _, token := range []string{"", f.node} {
		if response := f.request(t, http.MethodGet, "/api/v1/overview", token, nil); response.Code != http.StatusUnauthorized {
			t.Fatalf("runtime readiness authentication: %d", response.Code)
		}
	}
	var overview struct {
		Runtime runtimeStatus `json:"runtime_status"`
		Model   struct {
			Configured bool   `json:"configured"`
			Successes  uint64 `json:"successes"`
			Failures   uint64 `json:"failures"`
			Skipped    uint64 `json:"skipped"`
		} `json:"model"`
	}
	read := func() {
		t.Helper()
		response := f.request(t, http.MethodGet, "/api/v1/overview", f.admin, nil)
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &overview) != nil {
			t.Fatal(response.Code, response.Body.String())
		}
		for _, secret := range []string{f.admin, f.node, f.config.AuditKey, f.config.PrivacyKey, "model-secret-marker", "destination-secret-marker"} {
			if strings.Contains(response.Body.String(), secret) {
				t.Fatal("runtime readiness exposed a secret")
			}
		}
	}
	read()
	if overview.Runtime.NodeSummary.Registered != 1 || overview.Runtime.NodeSummary.Online != 0 || overview.Runtime.NodeSummary.Modes["observe"] != 1 || overview.Model.Configured || overview.Runtime.Agent.Actions != 0 || overview.Runtime.Notifications.Connectors != 0 {
		t.Fatalf("empty readiness: %+v", overview)
	}
	secondNodeToken(t, f)
	ctx := context.Background()
	for _, suffix := range []string{"-http", "-ssh", "-agent"} {
		if err := f.server.Store.Heartbeat(ctx, "edge-01"+suffix, 2); err != nil {
			t.Fatal(err)
		}
	}
	global, changed, err := f.server.Store.ChangePolicy(ctx, model.PolicyChange{
		ExpectedVersion: 1, Mode: "adaptive", ChallengeEnabled: true, SamplePercent: 60, TTLSeconds: 300,
	}, "")
	if err != nil || !changed {
		t.Fatal(global, changed, err)
	}
	if _, changed, err := f.server.Store.ChangePolicy(ctx, model.PolicyChange{
		ExpectedVersion: global.Version, Mode: "observe", SamplePercent: 20, TTLSeconds: 300,
	}, "edge-02"); err != nil || !changed {
		t.Fatal(changed, err)
	}
	if _, err := f.server.Store.CreateDecoy(ctx, store.DecoyInput{
		NodeID: "edge-01", Transport: "http", Label: "visible", Body: "synthetic", MediaType: "text/plain", Discoverable: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.server.Store.CreateDecoy(ctx, store.DecoyInput{
		NodeID: "edge-01", Transport: "http", Label: "private", Body: "synthetic", MediaType: "text/plain",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.server.Store.CreateDecoy(ctx, store.DecoyInput{
		NodeID: "edge-01", Transport: "agent", Label: "agent", Body: "synthetic", MediaType: "text/plain",
	}); err != nil {
		t.Fatal(err)
	}
	baseline := map[string]any{
		"node_id": "edge-01", "expected_version": 0, "allowed_actions": []string{"read"},
		"resource_prefixes": []string{"/srv/app"}, "decoy_prefixes": []string{"/vault"}, "max_actions_per_10m": 10,
	}
	if response := f.request(t, http.MethodPut, "/api/v1/agent-baselines/readiness-agent", f.admin, baseline); response.Code != http.StatusOK {
		t.Fatal(response.Code, response.Body.String())
	}
	now := model.Epoch(time.Now())
	if _, err := f.server.Store.DB.ExecContext(ctx, `INSERT INTO connectors(id,label,url,secret,status,version,created,updated)
		VALUES('active-fixture','active','https://example.test','destination-secret-marker','active',1,?,?),
		('pending-fixture','pending','https://example.test','destination-secret-marker','pending_approval',1,?,?)`, now, now, now, now); err != nil {
		t.Fatal(err)
	}
	if err := f.server.Store.EnqueueNotification(ctx, "readiness-fixture", "synthetic", map[string]any{}); err != nil {
		t.Fatal(err)
	}
	f.server.Config.LLMURL = "https://model.example.test"
	f.server.Config.LLMKey = "model-secret-marker"
	read()
	summary := overview.Runtime.NodeSummary
	if summary.Registered != 2 || summary.Online != 1 || summary.Overrides != 1 || summary.Modes["adaptive"] != 1 || summary.Modes["observe"] != 1 || summary.ChallengeNodes != 1 || summary.SamplePercentMin != 60 || summary.SamplePercentMax != 60 {
		t.Fatalf("effective node counts: %+v", summary)
	}
	if !overview.Model.Configured || overview.Model.Successes != 0 || overview.Model.Failures != 0 {
		t.Fatalf("configuration was confused with observed model calls: %+v", overview.Model)
	}
	if overview.Runtime.Agent.GatewaySeenNodes != 1 || overview.Runtime.Agent.GatewayOnlineNodes != 1 || overview.Runtime.Agent.Baselines != 1 || overview.Runtime.Agent.Actions != 0 || overview.Runtime.Agent.Pending != 2 {
		t.Fatalf("agent gateway/baseline was confused with actions: %+v", overview.Runtime.Agent)
	}
	if overview.Runtime.Decoys.HTTPActive != 2 || overview.Runtime.Decoys.HTTPDiscoverable != 1 || overview.Runtime.Notifications.Active != 1 || overview.Runtime.Notifications.PendingApproval != 1 || overview.Runtime.Notifications.Deliveries["pending"] != 1 {
		t.Fatalf("decoy/notification readiness: %+v", overview.Runtime)
	}
	if _, err := f.server.Store.DB.ExecContext(ctx, "UPDATE nodes SET revoked=1 WHERE id='edge-01'"); err != nil {
		t.Fatal(err)
	}
	read()
	if overview.Runtime.NodeSummary.Online != 0 || overview.Runtime.NodeSummary.Revoked != 1 || overview.Runtime.NodeSummary.ChallengeNodes != 0 || overview.Runtime.Agent.GatewayOnlineNodes != 0 || overview.Runtime.Decoys.HTTPActive != 0 || overview.Runtime.Decoys.HTTPDiscoverable != 0 {
		t.Fatalf("revoked node reported active readiness: %+v", overview.Runtime)
	}
}

func TestNodeAdminDiagnosticsKeepInternalPolicyWireUnchanged(t *testing.T) {
	f := newControlFixture(t)
	response := f.request(t, http.MethodGet, "/api/v1/nodes", f.admin, nil)
	var listed struct {
		Items []struct {
			Effective model.Policy `json:"effective_policy"`
			Source    string       `json:"policy_source"`
		} `json:"items"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &listed) != nil || len(listed.Items) != 1 || listed.Items[0].Source != "global" || listed.Items[0].Effective.Mode != "observe" {
		t.Fatal(response.Code, response.Body.String())
	}
	response = f.request(t, http.MethodGet, "/internal/v1/policy", f.node, nil)
	decoder := json.NewDecoder(response.Body)
	decoder.DisallowUnknownFields()
	var policy model.Policy
	if response.Code != http.StatusOK || decoder.Decode(&policy) != nil || policy.Mode != "observe" {
		t.Fatal("internal policy added incompatible diagnostics", response.Code)
	}
}

func TestPolicyNarrativeProfileValidationAndWireCompatibility(t *testing.T) {
	f := newControlFixture(t)

	// Invalid profile must be rejected with 422.
	invalid := f.request(t, http.MethodPut, "/api/v1/policy", f.admin, map[string]any{
		"expected_version": 1, "mode": "observe", "challenge_enabled": false, "sample_percent": 100,
		"narrative_profile": "bogus", "ttl_seconds": 900,
	})
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for invalid narrative_profile, got %d %s", invalid.Code, invalid.Body.String())
	}

	// Valid ops-portal profile saves on global policy and propagates to /internal/v1/policy.
	enabled := f.request(t, http.MethodPut, "/api/v1/policy", f.admin, map[string]any{
		"expected_version": 1, "mode": "observe", "challenge_enabled": false, "sample_percent": 100,
		"narrative_profile": "ops-portal", "ttl_seconds": 900,
	})
	if enabled.Code != http.StatusOK || !strings.Contains(enabled.Body.String(), `"narrative_profile":"ops-portal"`) {
		t.Fatalf("expected narrative_profile=ops-portal, got %d %s", enabled.Code, enabled.Body.String())
	}
	internalEnabled := f.request(t, http.MethodGet, "/internal/v1/policy", f.node, nil)
	if internalEnabled.Code != http.StatusOK || !strings.Contains(internalEnabled.Body.String(), `"narrative_profile":"ops-portal"`) {
		t.Fatalf("expected internal policy to include narrative_profile, got %d %s", internalEnabled.Code, internalEnabled.Body.String())
	}

	// Clearing back to empty omits narrative_profile from JSON wire (older sensor compatibility).
	disabled := f.request(t, http.MethodPut, "/api/v1/policy", f.admin, map[string]any{
		"expected_version": 2, "mode": "observe", "challenge_enabled": false, "sample_percent": 100,
		"narrative_profile": "", "ttl_seconds": 900,
	})
	if disabled.Code != http.StatusOK || strings.Contains(disabled.Body.String(), "narrative_profile") {
		t.Fatalf("expected omitted narrative_profile when empty, got %d %s", disabled.Code, disabled.Body.String())
	}
	internalDisabled := f.request(t, http.MethodGet, "/internal/v1/policy", f.node, nil)
	if internalDisabled.Code != http.StatusOK || strings.Contains(internalDisabled.Body.String(), "narrative_profile") {
		t.Fatalf("expected internal wire to omit narrative_profile when empty, got %d %s", internalDisabled.Code, internalDisabled.Body.String())
	}
}
