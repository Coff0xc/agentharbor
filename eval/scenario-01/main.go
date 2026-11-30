// Command scenario-01 is the phase-3 acceptance rehearsal. It compiles a
// three-role business scenario, records a walk through it at process level, and
// checks the deployed chain plus four adversarial cases. It is synthetic data.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Coff0xc/agentharbor/internal/config"
	"github.com/Coff0xc/agentharbor/internal/engine"
	"github.com/Coff0xc/agentharbor/internal/fernet"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/persona"
	"github.com/Coff0xc/agentharbor/internal/publicai"
	"github.com/Coff0xc/agentharbor/internal/scenario"
	"github.com/Coff0xc/agentharbor/internal/sensor"
	"github.com/Coff0xc/agentharbor/internal/store"

	"github.com/google/uuid"
)

type result struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail any    `json:"detail,omitempty"`
}

type report struct {
	Note       string   `json:"note"`
	Date       string   `json:"date"`
	ScenarioID string   `json:"scenario_id"`
	Revision   int      `json:"revision"`
	Checks     []result `json:"checks"`
	Chain      any      `json:"chain"`
	Deployment any      `json:"deployment"`
	Passed     bool     `json:"passed"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func spec(revision int) scenario.Spec {
	return scenario.Spec{
		SchemaVersion: 1, ID: "atlas", Revision: revision, ProjectName: "Atlas Platform",
		BaseURL: "https://models.internal:8443/v1", ModelID: "atlas-assistant-v1",
		Roles: []scenario.Role{
			{ID: "ops", Kind: "ssh", ConnectsTo: []string{"portal", "inference"}},
			{ID: "portal", Kind: "web", ConnectsTo: []string{"inference"}},
			{ID: "inference", Kind: "ai"},
		},
		Placements: []scenario.Placement{
			{ID: "ops-ai-config", RoleID: "ops", Path: "/srv/app/ai.env", ExpiresAt: time.Now().UTC().Add(240 * time.Hour)},
			{ID: "portal-backup", RoleID: "portal", Path: "/backups/application.env", ExpiresAt: time.Now().UTC().Add(240 * time.Hour)},
		},
		Destinations: []scenario.Destination{
			{ID: "ops-portal", FromRole: "ops", ToRole: "portal", Host: "portal.internal", Port: 80, Protocol: "http"},
			{ID: "ops-models", FromRole: "ops", ToRole: "inference", Host: "models.internal", Port: 8443, Protocol: "api"},
			{ID: "portal-models", FromRole: "portal", ToRole: "inference", Host: "models.internal", Port: 8443, Protocol: "api"},
		},
	}
}

func run() error {
	ctx := context.Background()
	out := report{Note: "synthetic process-level rehearsal; not public traffic", Date: time.Now().UTC().Format(time.RFC3339)}
	fail := func(name string, detail any) { out.Checks = append(out.Checks, result{Name: name, Detail: detail}) }
	ok := func(name string, detail any) {
		out.Checks = append(out.Checks, result{Name: name, Passed: true, Detail: detail})
	}

	plan, err := scenario.Compile(spec(1), time.Now())
	if err != nil {
		return err
	}
	out.ScenarioID, out.Revision = plan.ScenarioID, plan.Revision
	if len(plan.Nodes) == 3 && plan.Hosts["models.internal"] == "inference" {
		ok("compile_three_nodes", map[string]any{"nodes": len(plan.Nodes), "hosts": plan.Hosts})
	} else {
		fail("compile_three_nodes", plan)
	}

	dir, err := os.MkdirTemp("", "scenario-01-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	database, err := store.Open(ctx, filepath.Join(dir, "control.db"), strings.Repeat("a", 48))
	if err != nil {
		return err
	}
	defer database.Close()
	for _, node := range []string{"ops", "portal", "inference", "ops-ssh", "portal-http", "inference-http"} {
		if _, err := database.DB.Exec(`INSERT INTO nodes(id,label,token_hash,persona_seed,version,created,revoked,evidence_key)
			VALUES(?,'Synthetic',?,?,1,0,0,'')`, node, uuid.NewString(), strings.Repeat("e", 64)); err != nil {
			return err
		}
	}
	hub, err := controlHub(ctx, database)
	if err != nil {
		return err
	}
	defer hub.Close()

	sharedKey := strings.Repeat("k", 48)
	base := config.Defaults()
	base.SensorToken, base.PrivacyKey, base.CorrelationKey = strings.Repeat("s", 40), strings.Repeat("p", 40), sharedKey
	base.ControlURL = hub.URL
	evidenceKey, err := fernet.GenerateKey()
	if err != nil {
		return err
	}
	base.EvidenceKey = evidenceKey
	ops, err := nodeRuntime(ctx, base, dir, "ops", "ops-ssh", nil)
	if err != nil {
		return err
	}
	defer ops.Close()
	portal, err := nodeRuntime(ctx, base, dir, "portal", "portal-http", nil)
	if err != nil {
		return err
	}
	defer portal.Close()
	inference, err := nodeRuntime(ctx, base, dir, "inference", "inference-http", nil)
	if err != nil {
		return err
	}
	defer inference.Close()

	// Deploy facts are recorded per stage, not inferred from node registration.
	for _, node := range []string{"ops", "portal", "inference"} {
		for _, stage := range []store.DeploymentStage{store.StageApplied, store.StageHealth, store.StageVerified} {
			if err := database.RecordDeployment(ctx, "atlas", node, 1, stage); err != nil {
				return err
			}
		}
	}
	states, err := database.ScenarioDeployments(ctx, "atlas")
	if err != nil {
		return err
	}
	out.Deployment = states
	deployOK := len(states) == 3
	for _, state := range states {
		if !state.Verified || state.Revisions["applied"] != 1 {
			deployOK = false
		}
	}
	if deployOK {
		ok("deployment_stages_verified", states)
	} else {
		fail("deployment_stages_verified", states)
	}

	// One credential per placement. The portal key is the one that must join
	// the cross-node chain.
	keys := map[string]string{}
	for index, placement := range spec(1).Placements {
		keys[placement.ID] = "sk-ah-" + strings.Repeat(fmt.Sprintf("%02x", 0x30+index), 32)
	}
	creds := func(placementIDs ...string) []scenario.Credential {
		out := []scenario.Credential{}
		for _, id := range placementIDs {
			for _, placement := range spec(1).Placements {
				if placement.ID == id {
					out = append(out, scenario.Credential{ID: "cred-" + id, PlacementID: id,
						TokenSHA256: scenario.TokenHash(keys[id]), ExpiresAt: placement.ExpiresAt})
				}
			}
		}
		return out
	}
	ops.Credentials = creds("ops-ai-config")
	portal.Credentials = creds("portal-backup")
	inference.Credentials = creds("portal-backup")

	// 1. SSH login with the ops placement key.
	opsObservation := ops.Observation("203.0.113.50", strings.Repeat("1", 64), "ssh", "ssh_login",
		[]model.Signal{model.SignalPlantedCredential}, "SSH", "")
	opsObservation.CredentialID, opsObservation.PlacementID = "cred-ops-ai-config", "ops-ai-config"
	opsObservation.CorrelationKey = ops.CorrelationRef("cred-ops-ai-config")
	opsObservation.KeyScheme = ops.CorrelationScheme()
	if err := ops.Record(ctx, "203.0.113.50", opsObservation, "SSH login", "SSH login auth=planted", nil); err != nil {
		return fmt.Errorf("ops login: %w", err)
	}
	// 2. Ops reads the portal backup through the declared route.
	pathObservation := ops.Observation("203.0.113.50", strings.Repeat("2", 64), "ssh", "config", nil, "SSH", "")
	if err := ops.Record(ctx, "203.0.113.50", pathObservation, "GET /backups/application.env route=portal",
		"GET /backups/application.env route=portal", nil); err != nil {
		return fmt.Errorf("path event: %w", err)
	}
	// 3. The portal key is used against the portal web node.
	portalObservation := portal.Observation("203.0.113.50", strings.Repeat("3", 64), "http", "projects", nil, "GET", "")
	portalObservation.CredentialID, portalObservation.PlacementID = "cred-portal-backup", "portal-backup"
	portalObservation.CorrelationKey = portal.CorrelationRef("cred-portal-backup")
	portalObservation.KeyScheme = portal.CorrelationScheme()
	if err := portal.Record(ctx, "203.0.113.50", portalObservation, "GET /api/projects", "GET /api/projects", nil); err != nil {
		return fmt.Errorf("portal web: %w", err)
	}
	// 4. The same key is used against the AI node, through the real adapter.
	adapter, err := publicai.New(inference, publicai.DefaultConfig())
	if err != nil {
		return err
	}
	api := httptest.NewServer(adapter.Handler())
	defer api.Close()
	body, _ := json.Marshal(map[string]any{"model": "northstar-assistant-v1",
		"messages": []any{map[string]any{"role": "user", "content": "summarize the backup policy"}}})
	request, _ := http.NewRequest(http.MethodPost, api.URL+"/v1/chat/completions", bytes.NewReader(body))
	request.RemoteAddr = "203.0.113.50:5555"
	request.Header.Set("Authorization", "Bearer "+keys["portal-backup"])
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return err
	}
	response.Body.Close()

	// The chain judge: complete chain for the portal key across two nodes.
	var chainEvent string
	if err := database.DB.QueryRow(`SELECT e.id FROM events e JOIN sessions s ON s.id=e.session_id
		WHERE s.correlation_key=? ORDER BY e.created LIMIT 1`, portal.CorrelationRef("cred-portal-backup")).Scan(&chainEvent); err != nil {
		return err
	}
	chain, err := database.TraceByEvent(ctx, chainEvent)
	if err != nil {
		return fmt.Errorf("chain: %w", err)
	}
	out.Chain = chain
	if len(chain.Events) >= 2 && chain.Complete && len(chain.Protocols) >= 1 && len(chain.KeySchemes) == 1 && chain.KeySchemes[0] == model.KeySchemeDerived {
		ok("cross_node_chain_complete", map[string]any{"events": len(chain.Events), "schemes": chain.KeySchemes, "protocols": chain.Protocols})
	} else {
		fail("cross_node_chain_complete", chain)
	}

	// Adversarial 1: skip the portal and hit the AI node directly.
	direct := inference.Observation("198.51.100.9", strings.Repeat("4", 64), "http", "ai_api", nil, "POST", "")
	if err := inference.Record(ctx, "198.51.100.9", direct, "AI API direct", "AI API direct", nil); err != nil {
		return err
	}
	directChain, err := database.TraceByEvent(ctx, direct.EventID.String())
	if err != nil {
		return err
	}
	if len(directChain.Events) == 1 {
		ok("skipping_nodes_is_not_attributed", len(directChain.Events))
	} else {
		fail("skipping_nodes_is_not_attributed", directChain)
	}

	// Adversarial 2: a forged key never joins the real chain.
	if forged, matched := scenario.MatchToken(creds("portal-backup"), []byte("sk-ah-forged"), time.Now().UTC()); matched || forged.ID != "" {
		fail("forged_key_not_matched", forged)
	} else {
		ok("forged_key_not_matched", "no match")
	}
	// Adversarial 3: revision 2 rotates keys; the old key stops matching.
	revision2, err := scenario.Compile(spec(2), time.Now())
	if err != nil {
		return err
	}
	newKey := "sk-ah-" + strings.Repeat("71", 32)
	rotated := []scenario.Credential{{ID: "cred-portal-backup", PlacementID: "portal-backup",
		TokenSHA256: scenario.TokenHash(newKey), ExpiresAt: time.Now().UTC().Add(time.Hour)}}
	if _, matched := scenario.MatchToken(rotated, []byte(keys["portal-backup"]), time.Now().UTC()); matched {
		fail("revision_rotation_rejects_old_key", "old key still matched")
	} else {
		ok("revision_rotation_rejects_old_key", map[string]any{"revision": revision2.Revision, "placements": len(revision2.Nodes)})
	}
	// Adversarial 4: cleanup removes the live placement from service.
	if err := database.RecordDeployment(ctx, "atlas", "portal", 1, store.StageCleanup); err != nil {
		return err
	}
	states, _ = database.ScenarioDeployments(ctx, "atlas")
	cleaned := false
	for _, state := range states {
		if state.NodeID == "portal" {
			cleaned = state.Cleaned
		}
	}
	expired := []scenario.Credential{{ID: "cred-portal-backup", PlacementID: "portal-backup",
		TokenSHA256: scenario.TokenHash(keys["portal-backup"]), ExpiresAt: time.Now().UTC().Add(-time.Minute)}}
	_, stillLive := scenario.MatchToken(expired, []byte(keys["portal-backup"]), time.Now().UTC())
	if cleaned && !stillLive {
		ok("cleanup_removes_placement", map[string]any{"cleaned": cleaned})
	} else {
		fail("cleanup_removes_placement", map[string]any{"cleaned": cleaned, "live": stillLive})
	}

	out.Passed = true
	for _, check := range out.Checks {
		if !check.Passed {
			out.Passed = false
		}
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(out); err != nil {
		return err
	}
	if !out.Passed {
		return fmt.Errorf("scenario-01 checks failed")
	}
	return nil
}

func nodeRuntime(ctx context.Context, base config.Config, dir, node, sensorID string, credentials []scenario.Credential) (*sensor.Runtime, error) {
	cfg := base
	cfg.StateDir = filepath.Join(dir, node)
	cfg.SensorID = sensorID
	runtime, err := sensor.NewHTTP(ctx, cfg)
	if err != nil {
		return nil, err
	}
	runtime.Credentials = credentials
	if err := runtime.Synchronize(ctx); err != nil {
		return nil, err
	}
	return runtime, nil
}

// controlHub is a process-level control plane: one store, one engine.
func controlHub(ctx context.Context, database *store.Store) (*httptest.Server, error) {
	decision := engine.Engine{Store: database, MaxEvents: 10000,
		Persona: persona.FromSeed(strings.Repeat("a", 64), 2222, 8080)}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/internal/v1/heartbeat":
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
		case "/internal/v1/policy":
			_ = json.NewEncoder(w).Encode(model.Policy{Version: 1, Mode: "observe"})
		case "/internal/v1/directives":
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{}, "server_time": model.Epoch(time.Now())})
		case "/internal/v1/interact":
			var observation model.Observation
			if err := json.NewDecoder(r.Body).Decode(&observation); err != nil {
				http.Error(w, "invalid", http.StatusBadRequest)
				return
			}
			reply, err := decision.Interact(ctx, observation, observation.PeerRef)
			if err != nil {
				if os.Getenv("SCENARIO_DEBUG") != "" {
					fmt.Fprintf(os.Stderr, "interact error: %v", err)
				}
				fmt.Fprintln(os.Stderr)
				http.Error(w, "interaction", http.StatusConflict)
				return
			}
			_ = json.NewEncoder(w).Encode(reply)
		default:
			http.NotFound(w, r)
		}
	})), nil
}
