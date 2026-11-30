package engine

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/store"
	"github.com/google/uuid"
)

func TestPassiveHTTPReplayNeverActivatesChallengesOrDecoys(t *testing.T) {
	ctx := context.Background()
	engine := newWorkflowEngine(t, "adaptive", true, 100)
	engine.NodeID = "passive-01"
	if _, err := engine.Store.DB.Exec(`INSERT INTO nodes(id,label,token_hash,persona_seed,version,created) VALUES('passive-01','test','test','seed',1,1)`); err != nil {
		t.Fatal(err)
	}
	item, err := engine.Store.CreateDecoy(ctx, store.DecoyInput{NodeID: engine.NodeID, Transport: "http", Label: "Synthetic configuration", Body: "synthetic credential must not be returned", MediaType: "text/plain", Discoverable: true})
	if err != nil {
		t.Fatal(err)
	}
	obs := workflowObservation("http")
	obs.SensorID, obs.Respond, obs.Passive = engine.NodeID+"-http", false, true
	var observations []model.Observation
	for _, target := range []model.Target{"debug", "config", "projects", "managed_decoy", "managed_decoy"} {
		obs.EventID, obs.Target = uuid.New(), target
		if target == "managed_decoy" {
			obs.DecoyLocator = item.Locator
			if len(observations) == 4 {
				obs.Method = "HEAD"
			}
		}
		reply, err := engine.Interact(ctx, obs, obs.PeerRef)
		if err != nil || reply.Status != 503 || strings.Contains(reply.Body, item.Body) || strings.Contains(reply.Body, "diagnostic_check") || strings.Contains(reply.Body, item.Locator) {
			t.Fatalf("passive %s activated response: %+v %v", target, reply, err)
		}
		observations = append(observations, obs)
	}
	var signals, canary string
	if err := engine.Store.DB.QueryRow("SELECT signals,canary FROM sessions WHERE session_key=?", obs.SessionKey).Scan(&signals, &canary); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(signals, "challenge_issued") {
		t.Fatal("passive debug request retrospectively issued challenge")
	}
	obs.EventID, obs.Target, obs.DecoyLocator, obs.Canary = uuid.New(), "canary", "", canary
	obs.Signals = []model.Signal{model.SignalSemanticFollowup}
	if _, err := engine.Interact(ctx, obs, obs.PeerRef); err != nil {
		t.Fatal(err)
	}
	if err := engine.Store.DB.QueryRow("SELECT signals FROM sessions WHERE session_key=?", obs.SessionKey).Scan(&signals); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(signals, "semantic_followup") {
		t.Fatal("passive request created prerequisite for semantic followup")
	}
	for _, mode := range []string{"paused", "adaptive"} {
		policy, err := engine.Store.Policy(ctx, "")
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := engine.Store.ChangePolicy(ctx, model.PolicyChange{ExpectedVersion: policy.Version, Mode: mode, ChallengeEnabled: true, SamplePercent: 100, TTLSeconds: 300}, ""); err != nil {
			t.Fatal(err)
		}
		for _, saved := range observations {
			// Old stored replies cannot make a passive retry expose credentials.
			legacy, _ := json.Marshal(model.Reply{Status: 200, Body: item.Body, MediaType: "text/plain", Source: "rules"})
			if _, err := engine.Store.DB.Exec("UPDATE events SET response=? WHERE id=?", string(legacy), saved.EventID.String()); err != nil {
				t.Fatal(err)
			}
			reply, err := engine.Interact(ctx, saved, saved.PeerRef)
			if err != nil || reply.Status != 503 || strings.Contains(reply.Body, item.Body) {
				t.Fatalf("passive retry exposed old response under %s: %+v %v", mode, reply, err)
			}
		}
	}
	items, err := engine.Store.ListDecoys(ctx, engine.NodeID)
	if err != nil || len(items) != 1 || items[0].Hits != 2 || items[0].SuppressedHits != 2 || items[0].ResolvedHits != 0 || items[0].MetadataHits != 0 || items[0].DiscoveryLinks != 0 {
		t.Fatalf("passive/replayed observations counted as successful delivery: %+v %v", items, err)
	}
	var count int
	if err := engine.Store.DB.QueryRow("SELECT COUNT(*) FROM events").Scan(&count); err != nil || count != 6 {
		t.Fatalf("replay duplicated events: %d %v", count, err)
	}
}
