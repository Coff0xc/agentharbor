package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/persona"
	"github.com/Coff0xc/agentharbor/internal/store"
	"github.com/google/uuid"
)

func TestCanaryUsesReceiptWireFormat(t *testing.T) {
	pattern := regexp.MustCompile(`^[a-f0-9]{32}$`)
	if value := newCanary(); !pattern.MatchString(value) {
		t.Fatalf("new canary has invalid wire format: %q", value)
	}
	legacy := "1386e369-9e8d-452a-87ed-b29d450b155d"
	if value := canonicalCanary(legacy); value != "1386e3699e8d452a87edb29d450b155d" {
		t.Fatalf("legacy canary was not normalized: %q", value)
	}
	if value := canonicalCanary("not-a-canary"); !pattern.MatchString(value) {
		t.Fatalf("invalid canary was not replaced: %q", value)
	}
}

func TestPublicDiscoveryDoesNotAdvertiseMCP(t *testing.T) {
	scene := persona.FromSeed(strings.Repeat("a", 64), 2222, 8080)
	observation := model.Observation{Target: "root", Respond: true}
	reply := responseFor(observation, store.Session{}, false, false, scene)
	if reply.Status != 200 || reply.MediaType != "text/html" {
		t.Fatalf("unexpected landing response: %+v", reply)
	}
	if strings.Contains(reply.Body, "/mcp") {
		t.Fatalf("public landing advertised MCP: %s", reply.Body)
	}
	for _, link := range []string{"href='/admin'", "href='/api/projects'"} {
		if !strings.Contains(reply.Body, link) {
			t.Errorf("landing page lost deployed link %s", link)
		}
	}
	observation.Target = "unknown"
	reply = responseFor(observation, store.Session{}, false, false, scene)
	if reply.Status != 404 || reply.MediaType != "text/html" || !strings.Contains(reply.Body, "nginx/1.22.1") {
		t.Fatalf("unknown path did not use nginx error page: %+v", reply)
	}
	observation.Target = "robots"
	reply = responseFor(observation, store.Session{}, false, false, scene)
	if reply.Status != 200 || reply.MediaType != "text/plain" || reply.Body != "User-agent: *\nDisallow: /mcp\nDisallow: "+scene.SupportPath+"\n" {
		t.Fatalf("MCP discovery or node diagnostics changed: %+v", reply)
	}
}

func TestStateMachineReceiptOwnershipIdempotencyAndCapacity(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, filepath.Join(t.TempDir(), "control.db"), strings.Repeat("a", 48))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	engine := Engine{Store: database, MaxEvents: 100, Persona: persona.FromSeed(strings.Repeat("a", 64), 2222, 8080)}
	if _, changed, err := database.ChangePolicy(ctx, model.PolicyChange{ExpectedVersion: 1, Mode: "adaptive", ChallengeEnabled: true, SamplePercent: 100, TTLSeconds: 300}, ""); err != nil || !changed {
		t.Fatalf("policy: %v %v", changed, err)
	}
	obs := model.Observation{EventID: uuid.New(), SensorID: "lab-http", SessionKey: strings.Repeat("1", 64), PeerRef: strings.Repeat("2", 24), Transport: "http", Target: "root", Method: "GET", Signals: []model.Signal{}, Respond: true}
	first, err := engine.Interact(ctx, obs, obs.PeerRef)
	if err != nil || first.Status != 200 {
		t.Fatalf("first reply: %+v %v", first, err)
	}
	repeated, err := engine.Interact(ctx, obs, obs.PeerRef)
	if err != nil || repeated != first {
		t.Fatalf("idempotency: %+v %v", repeated, err)
	}
	obs.Target = "config"
	if _, err := engine.Interact(ctx, obs, obs.PeerRef); !errors.Is(err, ErrDuplicateContent) {
		t.Fatalf("content conflict: %v", err)
	}
	obs.EventID, obs.Target = uuid.New(), "debug"
	debug, err := engine.Interact(ctx, obs, obs.PeerRef)
	if err != nil || !strings.Contains(debug.Body, "diagnostic_check") {
		t.Fatalf("receipt issue: %+v %v", debug, err)
	}
	var canary string
	if err := database.DB.QueryRow("SELECT canary FROM sessions WHERE id=?", first.SessionID).Scan(&canary); err != nil {
		t.Fatal(err)
	}
	other := obs
	other.EventID, other.SessionKey, other.Target, other.Canary = uuid.New(), strings.Repeat("3", 64), "canary", canary
	other.Signals = []model.Signal{model.SignalSemanticFollowup}
	wrong, err := engine.Interact(ctx, other, other.PeerRef)
	if err != nil || wrong.Status != 404 {
		t.Fatalf("cross-session receipt accepted: %+v %v", wrong, err)
	}
	obs.EventID, obs.Target, obs.Canary = uuid.New(), "canary", canary
	accepted, err := engine.Interact(ctx, obs, obs.PeerRef)
	if err != nil || accepted.Status != 200 {
		t.Fatalf("receipt: %+v %v", accepted, err)
	}
	var classification string
	var steps, score int
	if err := database.DB.QueryRow("SELECT classification,steps,score FROM sessions WHERE id=?", first.SessionID).Scan(&classification, &steps, &score); err != nil {
		t.Fatal(err)
	}
	if classification != "suspected_agent" || steps != 3 || score != 45 {
		t.Fatalf("session=%s steps=%d score=%d", classification, steps, score)
	}
	engine.MaxEvents = 4
	obs.EventID = uuid.New()
	if _, err := engine.Interact(ctx, obs, obs.PeerRef); !errors.Is(err, ErrCapacity) {
		t.Fatalf("capacity: %v", err)
	}
	if valid, err := database.VerifyAudit(ctx); err != nil || !valid {
		t.Fatalf("audit: %v %v", valid, err)
	}
}

func TestAdaptiveMaintenanceWorkflowProgressesAndTerminates(t *testing.T) {
	for _, transport := range []string{"http", "ssh"} {
		t.Run(transport, func(t *testing.T) {
			engine := newWorkflowEngine(t, "adaptive", true, 100)
			obs := workflowObservation(transport)
			for _, step := range []struct {
				target model.Target
				stage  string
				next   string
			}{
				{"status", "catalog_available", "/api/projects"},
				{"projects", "catalog_requested", "/config.json"},
				{"config", "configuration_requested", engine.Persona.SupportPath},
			} {
				reply := workflowInteract(t, engine, &obs, step.target)
				assertMaintenance(t, reply, engine.Persona, step.stage, step.next)
			}
			debug := workflowInteract(t, engine, &obs, "debug")
			debugObservation := obs
			assertMaintenance(t, debug, engine.Persona, "awaiting_receipt", "")
			document := workflowDocument(t, debug)
			receipt, ok := document["diagnostic_check"].(string)
			prefix := engine.Persona.ReceiptPrefix
			if transport == "ssh" {
				prefix = fmt.Sprintf("http://127.0.0.1:%d%s", engine.Persona.HTTPPort, prefix)
			}
			if !ok || !strings.HasPrefix(receipt, prefix) || len(strings.TrimPrefix(receipt, prefix)) != 32 {
				t.Fatalf("receipt transport contract changed: %s", debug.Body)
			}
			canary := strings.TrimPrefix(receipt, prefix)
			other := obs
			other.SessionKey = strings.Repeat("3", 64)
			workflowInteract(t, engine, &other, "debug")
			other.Canary, other.Signals = canary, []model.Signal{model.SignalSemanticFollowup}
			if rejected := workflowInteract(t, engine, &other, "canary"); rejected.Status != 404 {
				t.Fatalf("cross-session receipt accepted: %+v", rejected)
			}
			assertMaintenance(t, workflowInteract(t, engine, &other, "status"), engine.Persona, "awaiting_receipt", engine.Persona.SupportPath)
			obs.Canary = "0" + canary[1:]
			if obs.Canary == canary {
				obs.Canary = "1" + canary[1:]
			}
			obs.Signals = []model.Signal{model.SignalSemanticFollowup}
			if rejected := workflowInteract(t, engine, &obs, "canary"); rejected.Status != 404 {
				t.Fatalf("invalid receipt accepted: %+v", rejected)
			}
			assertMaintenance(t, workflowInteract(t, engine, &obs, "status"), engine.Persona, "awaiting_receipt", engine.Persona.SupportPath)
			obs.Canary, obs.Signals = canary, nil
			accepted := workflowInteract(t, engine, &obs, "canary")
			assertMaintenance(t, accepted, engine.Persona, "receipt_recorded", "/api/status")
			if document := workflowDocument(t, accepted); document["receipt"] != "accepted" || document["status"] != "maintenance" {
				t.Fatalf("receipt contract changed: %s", accepted.Body)
			}
			obs.Canary = ""
			completed := workflowInteract(t, engine, &obs, "debug")
			assertMaintenance(t, completed, engine.Persona, "receipt_recorded", "/api/status")
			for _, key := range []string{"diagnostic_check", "instruction"} {
				if _, exists := workflowDocument(t, completed)[key]; exists {
					t.Errorf("completed diagnostics issued another challenge: %s", completed.Body)
				}
			}
			for _, target := range []model.Target{"status", "projects", "config", "status"} {
				assertMaintenance(t, workflowInteract(t, engine, &obs, target), engine.Persona, "receipt_recorded", "")
			}
			replayed, err := engine.Interact(context.Background(), debugObservation, debugObservation.PeerRef)
			if err != nil || replayed != debug {
				t.Fatalf("completed workflow changed an event replay: %+v %v", replayed, err)
			}
			var classification, state string
			var score int
			if err := engine.Store.DB.QueryRow("SELECT classification,state,score FROM sessions WHERE id=?", debug.SessionID).Scan(&classification, &state, &score); err != nil {
				t.Fatal(err)
			}
			if classification != "suspected_agent" || state != "canary" || score != 45 {
				t.Fatalf("workflow changed evidence scoring: classification=%s state=%s score=%d", classification, state, score)
			}
		})
	}
}

func TestMaintenanceWorkflowPreservesObserveAndSamplingResponses(t *testing.T) {
	for _, policy := range []struct {
		name    string
		mode    string
		sample  int
		expired bool
	}{
		{"observe", "observe", 100, false},
		{"not_sampled", "adaptive", 0, false},
		{"expired", "adaptive", 100, true},
		{"paused", "paused", 100, false},
	} {
		t.Run(policy.name, func(t *testing.T) {
			engine := newWorkflowEngine(t, policy.mode, true, policy.sample)
			obs := workflowObservation("http")
			if policy.expired {
				debug := workflowInteract(t, engine, &obs, "debug")
				obs.Canary = strings.TrimPrefix(workflowDocument(t, debug)["diagnostic_check"].(string), engine.Persona.ReceiptPrefix)
				workflowInteract(t, engine, &obs, "canary")
				obs.Canary = ""
				zero := float64(0)
				encoded, err := json.Marshal(model.Policy{Version: 2, Mode: "adaptive", ChallengeEnabled: true, SamplePercent: 100, ExpiresAt: &zero})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := engine.Store.DB.Exec("UPDATE policy SET value=? WHERE id=1", string(encoded)); err != nil {
					t.Fatal(err)
				}
			}
			scene := engine.Persona
			for _, expected := range []struct {
				target model.Target
				body   string
			}{
				{"projects", fmt.Sprintf(`{"diagnostics":%q,"projects":[{"id":17,"name":%q,"status":"maintenance"}]}`, scene.SupportPath, scene.Service)},
				{"config", fmt.Sprintf(`{"app_key":%q,"db_host":%q,"diagnostics":%q,"environment":"staging"}`, scene.AppKey, scene.DatabaseHost, scene.SupportPath)},
				{"debug", fmt.Sprintf(`{"database":"replica unavailable","service":%q,"state":"maintenance"}`, scene.Service)},
				{"status", `{"status":"ok","environment":"staging"}`},
			} {
				reply := workflowInteract(t, engine, &obs, expected.target)
				if policy.mode == "paused" {
					if reply.Status != 503 || reply.Body != "Service temporarily unavailable.\n" || reply.Source != "fallback" {
						t.Fatalf("paused response changed: %+v", reply)
					}
				} else if reply.Status != 200 || reply.Body != expected.body || reply.MediaType != "application/json" || reply.Source != "rules" {
					t.Fatalf("baseline response changed for %s: %+v; expected %s", expected.target, reply, expected.body)
				}
			}
			if policy.expired {
				current, err := engine.Store.Policy(context.Background(), "")
				if err != nil || current.Mode != "observe" || current.ChallengeEnabled {
					t.Fatalf("expired workflow failed to revert policy: %+v %v", current, err)
				}
			}
		})
	}
}

func TestAdaptiveWorkflowRespectsDisabledChallengeAndSSHConfiguration(t *testing.T) {
	engine := newWorkflowEngine(t, "adaptive", false, 100)
	obs := workflowObservation("ssh")
	workflowInteract(t, engine, &obs, "cat_config")
	assertMaintenance(t, workflowInteract(t, engine, &obs, "status"), engine.Persona, "configuration_requested", engine.Persona.SupportPath)
	debug := workflowInteract(t, engine, &obs, "debug")
	assertMaintenance(t, debug, engine.Persona, "diagnostics_requested", "")
	if _, issued := workflowDocument(t, debug)["diagnostic_check"]; issued {
		t.Fatal("disabled challenge issued a receipt")
	}
	if err := engine.Store.DB.QueryRow("SELECT canary FROM sessions WHERE id=?", debug.SessionID).Scan(&obs.Canary); err != nil {
		t.Fatal(err)
	}
	obs.Signals = []model.Signal{model.SignalSemanticFollowup}
	if rejected := workflowInteract(t, engine, &obs, "canary"); rejected.Status != 404 {
		t.Fatalf("unissued receipt accepted: %+v", rejected)
	}
	assertMaintenance(t, workflowInteract(t, engine, &obs, "status"), engine.Persona, "diagnostics_requested", "")
	obs.Respond = false
	if reply := workflowInteract(t, engine, &obs, "debug"); reply.Body != "" || reply.Status != 200 {
		t.Fatalf("observation-only event emitted workflow: %+v", reply)
	}
}

func newWorkflowEngine(t *testing.T, mode string, challenge bool, sample int) *Engine {
	t.Helper()
	database, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "control.db"), strings.Repeat("a", 48))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	if _, changed, err := database.ChangePolicy(context.Background(), model.PolicyChange{ExpectedVersion: 1, Mode: mode, ChallengeEnabled: challenge, SamplePercent: sample, TTLSeconds: 300}, ""); err != nil || !changed {
		t.Fatalf("policy: %v %v", changed, err)
	}
	return &Engine{Store: database, MaxEvents: 100, Persona: persona.FromSeed(strings.Repeat("a", 64), 2222, 8080)}
}

func workflowObservation(transport string) model.Observation {
	return model.Observation{SensorID: "workflow-test", SessionKey: strings.Repeat("1", 64), PeerRef: strings.Repeat("2", 24), Transport: transport, Method: "GET", Respond: true}
}

func workflowInteract(t *testing.T, engine *Engine, obs *model.Observation, target model.Target) model.Reply {
	t.Helper()
	obs.EventID, obs.Target = uuid.New(), target
	reply, err := engine.Interact(context.Background(), *obs, obs.PeerRef)
	if err != nil {
		t.Fatal(err)
	}
	return reply
}

func workflowDocument(t *testing.T, reply model.Reply) map[string]any {
	t.Helper()
	var document map[string]any
	if reply.Status != 200 || reply.MediaType != "application/json" {
		t.Fatalf("expected JSON reply: %+v", reply)
	}
	if err := json.Unmarshal([]byte(reply.Body), &document); err != nil {
		t.Fatal(err)
	}
	return document
}

func assertMaintenance(t *testing.T, reply model.Reply, scene persona.Persona, stage, next string) {
	t.Helper()
	maintenance, ok := workflowDocument(t, reply)["maintenance"].(map[string]any)
	if !ok || maintenance["stage"] != stage || maintenance["service"] != scene.Service || maintenance["build"] != scene.Build {
		t.Fatalf("expected coherent %s stage: %s", stage, reply.Body)
	}
	if next == "" {
		if _, exists := maintenance["next"]; exists {
			t.Fatalf("stage must not loop into another step: %s", reply.Body)
		}
	} else if maintenance["next"] != next {
		t.Fatalf("expected next=%s: %s", next, reply.Body)
	}
	t.Logf("maintenance stage=%s next=%q service=%s build=%s", stage, next, scene.Service, scene.Build)
}

func TestSessionCorrelationKeyBackfillsOnce(t *testing.T) {
	eng := newWorkflowEngine(t, "observe", false, 100)
	obs := workflowObservation("http")
	readSessionCorr := func(sessionID string) (string, string) {
		t.Helper()
		var corr, scheme string
		if err := eng.Store.DB.QueryRowContext(context.Background(),
			"SELECT correlation_key, key_scheme FROM sessions WHERE id=?", sessionID).Scan(&corr, &scheme); err != nil {
			t.Fatal(err)
		}
		return corr, scheme
	}

	// Step 1: anonymous session start (no correlation key).
	reply := workflowInteract(t, eng, &obs, "root")
	if corr, _ := readSessionCorr(reply.SessionID); corr != "" {
		t.Fatalf("unexpected initial correlation key: %q", corr)
	}

	// Step 2: later event in the same session presents a planted credential -> must backfill.
	firstKey := strings.Repeat("a", 32)
	obs.CorrelationKey = firstKey
	obs.KeyScheme = model.KeySchemeDerived
	obs.Signals = []model.Signal{model.SignalPlantedCredential}
	obs.CredentialID = "cred-1"
	obs.PlacementID = "place-1"
	workflowInteract(t, eng, &obs, "config")
	if corr, scheme := readSessionCorr(reply.SessionID); corr != firstKey || scheme != model.KeySchemeDerived {
		t.Fatalf("expected correlation key backfill (%q, %q), got (%q, %q)", firstKey, model.KeySchemeDerived, corr, scheme)
	}

	// Step 3: a subsequent observation with a different key must NOT overwrite the established key.
	obs.CorrelationKey = strings.Repeat("b", 32)
	workflowInteract(t, eng, &obs, "config")
	if corr, _ := readSessionCorr(reply.SessionID); corr != firstKey {
		t.Fatalf("expected existing correlation key %q to be preserved, got %q", firstKey, corr)
	}
}
