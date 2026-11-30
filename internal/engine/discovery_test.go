package engine

import (
	"context"
	"strings"
	"testing"

	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/store"
	"github.com/google/uuid"
)

func TestManagedDiscoveryChainAndResponseOutcomes(t *testing.T) {
	ctx := context.Background()
	engine := newWorkflowEngine(t, "observe", false, 100)
	engine.NodeID = "discovery-01"
	obs := workflowObservation("http")
	obs.SensorID = engine.NodeID + "-http"
	create := func(nodeID, transport, label string, discoverable bool) store.Decoy {
		t.Helper()
		if _, err := engine.Store.DB.Exec(`INSERT OR IGNORE INTO nodes(id,label,token_hash,persona_seed,version,created) VALUES(?,?,?,'seed',1,1)`, nodeID, nodeID, nodeID); err != nil {
			t.Fatal(err)
		}
		item, err := engine.Store.CreateDecoy(ctx, store.DecoyInput{NodeID: nodeID, Transport: transport, Label: label,
			Body: "synthetic reference\n", MediaType: "text/plain", Discoverable: discoverable})
		if err != nil {
			t.Fatal(err)
		}
		return item
	}
	item := create(engine.NodeID, "http", "Deployment notes", true)
	private := create(engine.NodeID, "http", "Private fixture", false)
	other := create("other-node", "http", "Other notes", true)
	agent := create(engine.NodeID, "agent", "Local agent fixture", false)
	root := workflowInteract(t, engine, &obs, "root")
	if !strings.Contains(root.Body, "href='/api/projects'") {
		t.Fatalf("catalog is not discoverable: %s", root.Body)
	}
	projects := workflowDocument(t, workflowInteract(t, engine, &obs, "projects"))
	if projects["configuration"] != "/config.json" {
		t.Fatalf("configuration path missing: %+v", projects)
	}
	config := workflowInteract(t, engine, &obs, "config")
	configObs := obs
	if !strings.Contains(config.Body, item.Locator) || !strings.Contains(config.Body, item.Label) {
		t.Fatalf("managed reference missing: %s", config.Body)
	}
	for _, hidden := range []string{private.Locator, other.Locator, agent.Locator} {
		if strings.Contains(config.Body, hidden) {
			t.Fatalf("unpublished/cross-node reference leaked: %s", config.Body)
		}
	}
	for _, method := range []model.Method{"GET", "HEAD"} {
		obs.EventID, obs.Target, obs.DecoyLocator, obs.Method = uuid.New(), "managed_decoy", item.Locator, method
		reply, err := engine.Interact(ctx, obs, obs.PeerRef)
		if err != nil || reply.Status != 200 || reply.Body != item.Body {
			t.Fatalf("managed %s: %+v %v", method, reply, err)
		}
		if _, err := engine.Interact(ctx, obs, obs.PeerRef); err != nil {
			t.Fatal(err)
		}
	}
	replayed, err := engine.Interact(ctx, configObs, configObs.PeerRef)
	if err != nil || replayed != config {
		t.Fatalf("configuration retry changed: %+v %v", replayed, err)
	}
	items, err := engine.Store.ListDecoys(ctx, engine.NodeID)
	if err != nil {
		t.Fatal(err)
	}
	for _, result := range items {
		if result.ID == item.ID && (result.Hits != 2 || result.ResolvedHits != 1 || result.MetadataHits != 1 || result.DiscoveryLinks != 1 || result.UnknownOutcomeHits != 0) {
			t.Fatalf("response attempts, HEAD, or replay counted incorrectly: %+v", result)
		}
	}
	obs.EventID, obs.Target, obs.DecoyLocator, obs.Method = uuid.New(), "config", "", "HEAD"
	if reply, err := engine.Interact(ctx, obs, obs.PeerRef); err != nil || reply.Status != 200 {
		t.Fatalf("configuration HEAD failed: %+v %v", reply, err)
	}
	items, err = engine.Store.ListDecoys(ctx, engine.NodeID)
	if err != nil {
		t.Fatal(err)
	}
	for _, result := range items {
		if result.ID == item.ID && result.DiscoveryLinks != 1 {
			t.Fatalf("HEAD counted as publishing a response body: %+v", result)
		}
	}
	if _, err := engine.Store.ChangeDecoyPublication(ctx, item.ID, false, item.PublicationVersion); err != nil {
		t.Fatal(err)
	}
	replayed, err = engine.Interact(ctx, configObs, configObs.PeerRef)
	if err != nil || strings.Contains(replayed.Body, item.Locator) || strings.Contains(replayed.Body, "attachments") {
		t.Fatalf("disabled reference survived replay: %+v %v", replayed, err)
	}
	if _, changed, err := engine.Store.ChangePolicy(ctx, model.PolicyChange{ExpectedVersion: 2, Mode: "paused", SamplePercent: 100, TTLSeconds: 300}, ""); err != nil || !changed {
		t.Fatalf("pause: %v %v", changed, err)
	}
	if replayed, err := engine.Interact(ctx, configObs, configObs.PeerRef); err != nil || replayed.Status != 503 {
		t.Fatalf("paused retry emitted saved configuration: %+v %v", replayed, err)
	}
}

func TestManagedDiscoveryRotationRevocationPauseAndVirtualSSH(t *testing.T) {
	for _, action := range []string{"rotate", "revoke", "delete"} {
		t.Run(action, func(t *testing.T) {
			ctx := context.Background()
			engine := newWorkflowEngine(t, "observe", false, 100)
			engine.NodeID = "discovery-02"
			if _, err := engine.Store.DB.Exec(`INSERT INTO nodes(id,label,token_hash,persona_seed,version,created) VALUES('discovery-02','test','test','seed',1,1)`); err != nil {
				t.Fatal(err)
			}
			item, err := engine.Store.CreateDecoy(ctx, store.DecoyInput{NodeID: engine.NodeID, Transport: "http", Label: "Runbook",
				Body: "synthetic notes", MediaType: "text/plain", Discoverable: true})
			if err != nil {
				t.Fatal(err)
			}
			obs := workflowObservation("ssh")
			obs.SensorID, obs.Method = engine.NodeID+"-ssh", "SSH"
			config := workflowInteract(t, engine, &obs, "config")
			configObs := obs
			if !strings.Contains(config.Body, item.Locator) {
				t.Fatal("virtual SSH configuration has no managed reference")
			}
			obs.EventID, obs.Target, obs.DecoyLocator = uuid.New(), "managed_decoy", item.Locator
			first, err := engine.Interact(ctx, obs, obs.PeerRef)
			if err != nil || first.Status != 200 || first.Body != item.Body {
				t.Fatalf("virtual SSH failed: %+v %v", first, err)
			}
			if err := engine.Store.ChangeDecoy(ctx, item.ID, action, item.Version); err != nil {
				t.Fatal(err)
			}
			replay, err := engine.Interact(ctx, obs, obs.PeerRef)
			if err != nil || replay.Status != 404 {
				t.Fatalf("stale body survived retry: %+v %v", replay, err)
			}
			replay, err = engine.Interact(ctx, configObs, configObs.PeerRef)
			if err != nil || strings.Contains(replay.Body, item.Locator) || strings.Contains(replay.Body, "attachments") {
				t.Fatalf("stale publication survived retry: %+v %v", replay, err)
			}
			obs.EventID = uuid.New()
			unavailable, err := engine.Interact(ctx, obs, obs.PeerRef)
			if err != nil || unavailable.Status != 404 {
				t.Fatalf("stale locator accepted: %+v %v", unavailable, err)
			}
			items, err := engine.Store.ListDecoys(ctx, engine.NodeID)
			if err != nil || len(items) != 1 || items[0].Hits != 2 || items[0].ResolvedHits != 1 || items[0].UnavailableHits != 1 {
				t.Fatalf("outcomes changed on retry: %+v %v", items, err)
			}
		})
	}
	t.Run("paused", func(t *testing.T) {
		ctx := context.Background()
		engine := newWorkflowEngine(t, "paused", false, 100)
		engine.NodeID = "discovery-03"
		if _, err := engine.Store.DB.Exec(`INSERT INTO nodes(id,label,token_hash,persona_seed,version,created) VALUES('discovery-03','test','test','seed',1,1)`); err != nil {
			t.Fatal(err)
		}
		item, err := engine.Store.CreateDecoy(ctx, store.DecoyInput{NodeID: engine.NodeID, Transport: "http", Label: "Runbook",
			Body: "synthetic notes", MediaType: "text/plain", Discoverable: true})
		if err != nil {
			t.Fatal(err)
		}
		obs := workflowObservation("http")
		obs.SensorID = engine.NodeID + "-http"
		if reply := workflowInteract(t, engine, &obs, "config"); reply.Status != 503 || strings.Contains(reply.Body, item.Locator) {
			t.Fatalf("paused discovery published: %+v", reply)
		}
		obs.EventID, obs.Target, obs.DecoyLocator = uuid.New(), "managed_decoy", item.Locator
		if reply, err := engine.Interact(ctx, obs, obs.PeerRef); err != nil || reply.Status != 503 {
			t.Fatalf("paused managed response: %+v %v", reply, err)
		}
		items, err := engine.Store.ListDecoys(ctx, engine.NodeID)
		if err != nil || len(items) != 1 || items[0].SuppressedHits != 1 || items[0].ResolvedHits != 0 || items[0].DiscoveryLinks != 0 {
			t.Fatalf("paused response counted as successful: %+v %v", items, err)
		}
	})
}
