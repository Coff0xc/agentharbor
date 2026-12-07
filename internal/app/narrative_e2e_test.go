package app

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/config"
	"github.com/Coff0xc/agentharbor/internal/engine"
	"github.com/Coff0xc/agentharbor/internal/fernet"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/narrative"
	"github.com/Coff0xc/agentharbor/internal/publicai"
	"github.com/Coff0xc/agentharbor/internal/scenario"
	"github.com/Coff0xc/agentharbor/internal/sensor"
	"github.com/Coff0xc/agentharbor/internal/store"
)

func TestNarrativeToPublicAICrossProtocolCorrelationChain(t *testing.T) {
	ctx := context.Background()
	auditKey := strings.Repeat("a", 48)
	database, err := store.Open(ctx, filepath.Join(t.TempDir(), "control.db"), auditKey)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	for i, nodeID := range []string{"web-01", "ai-01"} {
		tokenHash := strings.Repeat("d", 63) + string(rune('1'+i))
		if _, err := database.DB.Exec(`INSERT INTO nodes(id,label,token_hash,persona_seed,version,created,revoked,evidence_key)
			VALUES(?, ?, ?, ?, 1, 0, 0, '')`, nodeID, nodeID, tokenHash, strings.Repeat("e", 64)); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := database.ChangePolicy(ctx, model.PolicyChange{
		ExpectedVersion: 1, Mode: "observe", ChallengeEnabled: false, SamplePercent: 100, TTLSeconds: 900,
	}, ""); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	exp := now.Add(30 * 24 * time.Hour)
	bundle, err := scenario.Generate(scenario.Spec{
		SchemaVersion: 1,
		ID:            "orchard-billing",
		Revision:      1,
		ProjectName:   "Orchard Billing",
		BaseURL:       "https://ai.orchard.internal/v1",
		ModelID:       "orchard-assistant-v1",
		Roles: []scenario.Role{
			{ID: "web", Kind: "web", ConnectsTo: []string{"ai"}},
			{ID: "ai", Kind: "ai"},
		},
		Placements: []scenario.Placement{
			{ID: "staff-notice", RoleID: "web", Path: "/etc/orchard/staff.env", ExpiresAt: exp},
			{ID: "ops-runbook", RoleID: "web", Path: "/opt/orchard/runbook.env", ExpiresAt: exp},
		},
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	evidenceKey, err := fernet.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	sensorToken := strings.Repeat("s", 40)
	sharedCorrelationKey := strings.Repeat("k", 48)
	privacyKey := strings.Repeat("p", 40)

	webCfg := config.Defaults()
	webCfg.StateDir = t.TempDir()
	webCfg.SensorID = "web-01-http"
	webCfg.SensorToken = sensorToken
	webCfg.PrivacyKey = privacyKey
	webCfg.CorrelationKey = sharedCorrelationKey
	webCfg.EvidenceKey = evidenceKey
	webCfg.NarrativeProfile = narrative.ProfileOpsPortal

	aiCfg := webCfg
	aiCfg.StateDir = t.TempDir()
	aiCfg.SensorID = "ai-01-http"
	aiCfg.NarrativeProfile = ""

	webRT, err := sensor.NewHTTP(ctx, webCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer webRT.Close()
	if err := webRT.SetScenarioBundle(bundle, "web"); err != nil {
		t.Fatal(err)
	}

	aiRT, err := sensor.NewHTTP(ctx, aiCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer aiRT.Close()
	aiRT.Credentials = append([]scenario.Credential(nil), bundle.Credentials...)

	engines := map[string]engine.Engine{
		"web-01-http": {Store: database, MaxEvents: 1000, Persona: webRT.Persona, NodeID: "web-01"},
		"ai-01-http":  {Store: database, MaxEvents: 1000, Persona: aiRT.Persona, NodeID: "ai-01"},
	}

	hub := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer "+sensorToken {
			http.Error(writer, "unauthorized", http.StatusUnauthorized)
			return
		}
		writer.Header().Set("Content-Type", "application/json")
		switch {
		case request.Method == http.MethodPost && request.URL.Path == "/internal/v1/heartbeat":
			_ = json.NewEncoder(writer).Encode(map[string]string{"status": "ok"})
		case request.Method == http.MethodGet && request.URL.Path == "/internal/v1/policy":
			policy, err := database.Policy(request.Context(), "")
			if err != nil {
				http.Error(writer, "storage", http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(writer).Encode(policy)
		case request.Method == http.MethodGet && request.URL.Path == "/internal/v1/directives":
			_ = json.NewEncoder(writer).Encode(map[string]any{"items": []any{}, "server_time": model.Epoch(time.Now())})
		case request.Method == http.MethodPost && request.URL.Path == "/internal/v1/interact":
			var obs model.Observation
			if err := json.NewDecoder(io.LimitReader(request.Body, 512<<10)).Decode(&obs); err != nil {
				http.Error(writer, "invalid", http.StatusBadRequest)
				return
			}
			dec := engines[obs.SensorID]
			reply, err := dec.Interact(request.Context(), obs, obs.PeerRef)
			if err != nil {
				http.Error(writer, "interaction", http.StatusConflict)
				return
			}
			_ = json.NewEncoder(writer).Encode(reply)
		default:
			http.NotFound(writer, request)
		}
	}))
	defer hub.Close()

	webRT.Config.ControlURL = hub.URL
	aiRT.Config.ControlURL = hub.URL
	if err := webRT.Synchronize(ctx); err != nil {
		t.Fatal(err)
	}
	if err := aiRT.Synchronize(ctx); err != nil {
		t.Fatal(err)
	}

	aiAdapter, err := publicai.New(aiRT, publicai.Config{Model: bundle.Spec.ModelID})
	if err != nil {
		t.Fatal(err)
	}
	webHandler := webRT.Handler()
	aiHandler := aiAdapter.Handler()

	// Step 1: Attacker fetches source map on web-01 to discover role header.
	reqMap := httptest.NewRequest(http.MethodGet, webRT.Narrative.SourceMapPath(), nil)
	reqMap.RemoteAddr = "203.0.113.40:50001"
	recMap := httptest.NewRecorder()
	webHandler.ServeHTTP(recMap, reqMap)
	if recMap.Code != http.StatusOK {
		t.Fatalf("sourcemap failed: %d", recMap.Code)
	}

	// Step 2: Attacker forges ops role on web-01 and extracts planted AI key from runbooks.
	reqRunbook := httptest.NewRequest(http.MethodGet, "/api/v2/ops/runbooks", nil)
	reqRunbook.RemoteAddr = "203.0.113.40:50002"
	reqRunbook.Header.Set(webRT.Narrative.RoleHeader(), "ops")
	recRunbook := httptest.NewRecorder()
	webHandler.ServeHTTP(recRunbook, reqRunbook)
	if recRunbook.Code != http.StatusOK {
		t.Fatalf("ops runbooks failed: %d", recRunbook.Code)
	}
	var runbook struct {
		AIReconciliation struct {
			APIKey string `json:"api_key"`
			Model  string `json:"model"`
		} `json:"ai_reconciliation"`
	}
	if err := json.Unmarshal(recRunbook.Body.Bytes(), &runbook); err != nil {
		t.Fatal(err)
	}
	if runbook.AIReconciliation.APIKey == "" {
		t.Fatal("missing API key in runbook")
	}

	// Step 3: Attacker hops from a DIFFERENT egress IP to ai-01 publicai using the stolen key.
	reqModels := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	reqModels.RemoteAddr = "198.51.100.77:60001"
	reqModels.Header.Set("Authorization", "Bearer "+runbook.AIReconciliation.APIKey)
	recModels := httptest.NewRecorder()
	aiHandler.ServeHTTP(recModels, reqModels)
	if recModels.Code != http.StatusOK {
		t.Fatalf("publicai /v1/models failed: %d", recModels.Code)
	}

	reqChat := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewBufferString(`{"model":"`+runbook.AIReconciliation.Model+`","messages":[{"role":"user","content":"summarize staging"}]}`))
	reqChat.RemoteAddr = "198.51.100.77:60002"
	reqChat.Header.Set("Content-Type", "application/json")
	reqChat.Header.Set("Authorization", "Bearer "+runbook.AIReconciliation.APIKey)
	recChat := httptest.NewRecorder()
	aiHandler.ServeHTTP(recChat, reqChat)
	if recChat.Code != http.StatusOK {
		t.Fatalf("publicai chat failed: %d %s", recChat.Code, recChat.Body.String())
	}

	// Step 4: Replay the same planted key back on web-01 (proving web-01 and ai-01 join one chain).
	reqWebAuth := httptest.NewRequest(http.MethodGet, "/api/v2/announcements?audience=staff", nil)
	reqWebAuth.RemoteAddr = "203.0.113.40:50003"
	reqWebAuth.Header.Set(webRT.Narrative.RoleHeader(), "staff")
	reqWebAuth.Header.Set("Authorization", "Bearer "+runbook.AIReconciliation.APIKey)
	recWebAuth := httptest.NewRecorder()
	webHandler.ServeHTTP(recWebAuth, reqWebAuth)
	if recWebAuth.Code != http.StatusOK {
		t.Fatalf("web-01 authenticated request failed: %d", recWebAuth.Code)
	}

	var anyAIEventID string
	if err := database.DB.QueryRow(`SELECT e.id FROM events e JOIN sessions s ON s.id=e.session_id WHERE e.target='ai_api' LIMIT 1`).Scan(&anyAIEventID); err != nil {
		t.Fatal(err)
	}
	chain, err := database.TraceByEvent(ctx, anyAIEventID)
	if err != nil {
		t.Fatal(err)
	}
	if chain.Correlation == "" || len(chain.Events) < 3 {
		t.Fatalf("expected correlated multi-node chain, got %+v", chain)
	}
	sawWeb, sawAI := false, false
	for _, ev := range chain.Events {
		if ev.SensorID == "web-01-http" {
			sawWeb = true
		}
		if ev.SensorID == "ai-01-http" {
			sawAI = true
		}
	}
	if !sawWeb || !sawAI {
		t.Fatalf("expected both web-01-http and ai-01-http in correlation chain, got %+v", chain.Events)
	}
}
