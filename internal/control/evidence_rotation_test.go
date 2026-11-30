package control

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/delivery"
	"github.com/Coff0xc/agentharbor/internal/evidence"
	"github.com/Coff0xc/agentharbor/internal/insider"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/nodes"
	"github.com/Coff0xc/agentharbor/internal/sensor"
	"github.com/google/uuid"
)

func TestRotatedEvidenceHistoricalReadsAndQueuedHTTPSSH(t *testing.T) {
	ctx := context.Background()
	fixture := newControlFixture(t)
	key, err := fixture.server.Registry.EvidenceKey(ctx, "edge-01")
	if err != nil {
		t.Fatal(err)
	}
	type sample struct {
		observation model.Observation
		sessionID   string
	}
	var samples []sample
	for _, transport := range []string{"http", "ssh"} {
		for range 2 {
			obs := model.Observation{EventID: uuid.New(), SensorID: "edge-01-" + transport, SessionKey: strings.Repeat("a", 64), PeerRef: strings.Repeat("b", 24), Transport: transport, Target: "config", Method: "GET", Signals: []model.Signal{}}
			var terminal *model.TerminalCapture
			if transport == "ssh" {
				obs.Method = "SSH"
				terminal = &model.TerminalCapture{CWD: "/srv", Stdin: "cat .env", Stdout: "synthetic"}
			}
			obs.Evidence, err = evidence.Capture(key, "192.0.2.73", transport, "rotation test", "synthetic", obs.EventID, obs.SensorID, terminal)
			if err != nil {
				t.Fatal(err)
			}
			samples = append(samples, sample{observation: obs})
		}
	}
	connectionID := uuid.NewString()
	lifecycle := controlLifecycleObservation(t, fixture, "192.0.2.73", connectionID, "connected")
	for _, index := range []int{0, 2} {
		response := fixture.request(t, http.MethodPost, "/internal/v1/interact", fixture.node, samples[index].observation)
		if response.Code != http.StatusOK {
			t.Fatalf("initial: %d %s", response.Code, response.Body.String())
		}
		var reply model.Reply
		if err := json.Unmarshal(response.Body.Bytes(), &reply); err != nil {
			t.Fatal(err)
		}
		samples[index].sessionID = reply.SessionID
	}
	action := insider.Action{EventID: uuid.NewString(), AgentID: "rotation-agent", Principal: "svc", Action: "read", Resource: "/srv/app", ObservedAt: model.Epoch(time.Now())}
	if response := fixture.request(t, http.MethodPost, "/internal/v1/agent-actions", fixture.node, action); response.Code != http.StatusAccepted {
		t.Fatal(response.Body.String())
	}
	before, found, err := fixture.server.Store.AgentEvent(ctx, action.EventID)
	if err != nil || !found {
		t.Fatal("missing agent event")
	}
	rotation := fixture.request(t, http.MethodPost, "/api/v1/nodes/edge-01/evidence-key", fixture.admin, nodes.VersionInput{ExpectedVersion: 1})
	if rotation.Code != http.StatusOK {
		t.Fatalf("rotation: %d %s", rotation.Code, rotation.Body.String())
	}
	for _, index := range []int{1, 3} {
		response := fixture.request(t, http.MethodPost, "/internal/v1/interact", fixture.node, samples[index].observation)
		if response.Code != http.StatusOK {
			t.Fatalf("old-key queue rejected: %d %s", response.Code, response.Body.String())
		}
	}
	if response := fixture.request(t, http.MethodPost, "/internal/v1/interact", fixture.node, lifecycle); response.Code != http.StatusOK {
		t.Fatalf("old-key lifecycle rejected: %s", response.Body.String())
	}
	// Revocation stops ingestion while preserving authorized historical reads.
	if _, err := fixture.server.Registry.Credential(ctx, "edge-01", 2, false); err != nil {
		t.Fatal(err)
	}
	paths := []string{"/api/v1/agent-events/" + action.EventID + "/evidence", "/api/v1/ssh-connections/" + connectionID + "/evidence"}
	for _, index := range []int{0, 2} {
		paths = append(paths, "/api/v1/sessions/"+samples[index].sessionID+"/evidence", "/api/v1/sessions/"+samples[index].sessionID+"/source-identity")
	}
	for _, path := range paths {
		response := fixture.request(t, http.MethodPost, path, fixture.admin, nil)
		if response.Code != http.StatusOK {
			t.Fatalf("historical read %s: %d %s", path, response.Code, response.Body.String())
		}
	}
	after, _, err := fixture.server.Store.AgentEvent(ctx, action.EventID)
	if err != nil || before.Evidence != after.Evidence {
		t.Fatal("historical ciphertext rewritten")
	}
	if response := fixture.request(t, http.MethodPost, "/internal/v1/interact", fixture.node, lifecycle); response.Code != http.StatusUnauthorized {
		t.Fatal("revoked node still ingests")
	}
}

func TestEvidenceRotationAPIReportsHistoryCapacity(t *testing.T) {
	fixture := newControlFixture(t)
	for version := 1; version <= nodes.MaxHistoricalEvidenceKeys; version++ {
		if _, err := fixture.server.Registry.RotateEvidenceKey(context.Background(), "edge-01", version); err != nil {
			t.Fatal(err)
		}
	}
	response := fixture.request(t, http.MethodPost, "/api/v1/nodes/edge-01/evidence-key", fixture.admin, nodes.VersionInput{ExpectedVersion: nodes.MaxHistoricalEvidenceKeys + 1})
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "evidence_key_history_full") {
		t.Fatalf("capacity: %d %s", response.Code, response.Body.String())
	}
}

func TestSSHInteractiveOutboxSurvivesRotationAndRestart(t *testing.T) {
	for _, corrupted := range []bool{false, true} {
		name := "old-key"
		if corrupted {
			name = "corrupted"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			fixture := newControlFixture(t)
			runtime := registeredRuntime(t, fixture, "ssh")
			observation := runtime.Observation("192.0.2.73", strings.Repeat("a", 64), "ssh", "config", nil, "SSH", "")
			observation.Respond = true
			sealed, err := evidence.Capture(runtime.Config.EvidenceKey, "192.0.2.73", "ssh", "GET /config.json", "GET /config.json", observation.EventID, observation.SensorID, nil)
			if err != nil {
				t.Fatal(err)
			}
			observation.Evidence = sealed
			if corrupted {
				observation.Evidence = "invalid-ciphertext"
			}
			if err := runtime.Outbox.Put(ctx, observation); err != nil {
				t.Fatal(err)
			}
			cfg := runtime.Config
			if err := runtime.Close(); err != nil {
				t.Fatal(err)
			}
			rotated, err := fixture.server.Registry.RotateEvidenceKey(ctx, "edge-01", 1)
			if err != nil {
				t.Fatal(err)
			}
			cfg.EvidenceKey = rotated["evidence_key"].(string)
			restarted, err := sensor.NewTerminal(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer restarted.Close()
			syncErr := restarted.Synchronize(ctx)
			batch, err := restarted.Outbox.Batch(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if corrupted {
				if syncErr == nil || len(batch) != 1 || batch[0].Evidence != observation.Evidence {
					t.Fatalf("corrupt queued evidence lost or accepted: err=%v count=%d", syncErr, len(batch))
				}
				stats, err := restarted.Outbox.Stats(ctx)
				if err != nil || stats.DeferredByStatus[400] != 1 {
					t.Fatalf("control rejection not persisted: %+v %v", stats, err)
				}
				if _, found, err := restarted.Outbox.Next(ctx, delivery.OrdinaryLane, time.Now()); err != nil || found {
					t.Fatalf("invalid evidence retry was not deferred: %v", err)
				}
				return
			}
			if syncErr != nil || len(batch) != 0 {
				t.Fatalf("old-key queue stuck: err=%v count=%d", syncErr, len(batch))
			}
			var stored string
			if err := fixture.server.Store.DB.QueryRow("SELECT sealed FROM event_evidence WHERE event_id=?", observation.EventID.String()).Scan(&stored); err != nil || stored != sealed {
				t.Fatalf("replayed ciphertext changed or missing: %v", err)
			}
		})
	}
}
