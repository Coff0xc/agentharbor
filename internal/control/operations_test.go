package control

import (
	"github.com/Coff0xc/agentharbor/internal/insider"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/notify"
	"github.com/Coff0xc/agentharbor/internal/store"
	"context"
	"encoding/json"
	"fmt"
	"github.com/google/uuid"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestDecoyPublicationAPIUsesIndependentVersion(t *testing.T) {
	f := newControlFixture(t)
	created := f.request(t, http.MethodPost, "/api/v1/decoys", f.admin, store.DecoyInput{
		NodeID: "edge-01", Transport: "http", Label: "Attachment", Body: "synthetic-only", MediaType: "text/plain",
	})
	var decoy store.Decoy
	if created.Code != http.StatusCreated || json.Unmarshal(created.Body.Bytes(), &decoy) != nil || decoy.Discoverable || decoy.PublicationVersion != 0 {
		t.Fatal(created.Code, created.Body.String())
	}
	path := "/api/v1/decoys/" + decoy.ID + "/publication"
	input := map[string]any{"discoverable": true, "expected_version": 0}
	for _, token := range []string{"", f.node} {
		if response := f.request(t, http.MethodPut, path, token, input); response.Code != http.StatusUnauthorized {
			t.Fatalf("publication authentication: %d %s", response.Code, response.Body.String())
		}
	}
	for _, invalid := range []map[string]any{
		{}, {"discoverable": true}, {"expected_version": 0}, {"discoverable": nil, "expected_version": 0},
		{"discoverable": true, "expected_version": nil}, {"discoverable": "yes", "expected_version": 0},
		{"discoverable": true, "expected_version": -1}, {"discoverable": true, "expected_version": 1 << 31},
		{"discoverable": true, "expected_version": 0, "unexpected": 1},
	} {
		if response := f.request(t, http.MethodPut, path, f.admin, invalid); response.Code != http.StatusUnprocessableEntity {
			t.Fatalf("invalid publication payload %+v: %d %s", invalid, response.Code, response.Body.String())
		}
	}
	published := f.request(t, http.MethodPut, path, f.admin, input)
	var publication store.DecoyPublication
	if published.Code != http.StatusOK || json.Unmarshal(published.Body.Bytes(), &publication) != nil || !publication.Discoverable || publication.PublicationVersion != 1 || publication.DecoyID != decoy.ID {
		t.Fatal(published.Code, published.Body.String())
	}
	if response := f.request(t, http.MethodPut, path, f.admin, input); response.Code != http.StatusConflict {
		t.Fatalf("stale publication accepted: %d %s", response.Code, response.Body.String())
	}
	listed := f.request(t, http.MethodGet, "/api/v1/decoys", f.admin, nil)
	var result struct {
		Items []store.Decoy `json:"items"`
	}
	if listed.Code != http.StatusOK || json.Unmarshal(listed.Body.Bytes(), &result) != nil || len(result.Items) != 1 {
		t.Fatal(listed.Code, listed.Body.String())
	}
	item := result.Items[0]
	if !item.Discoverable || item.PublicationVersion != 1 || item.Version != decoy.Version || item.Locator != decoy.Locator {
		t.Fatalf("publication changed the locator lifecycle: %+v", item)
	}
	if response := f.request(t, http.MethodPut, "/api/v1/decoys/"+uuid.NewString()+"/publication", f.admin, input); response.Code != http.StatusNotFound {
		t.Fatalf("missing publication target: %d %s", response.Code, response.Body.String())
	}
	agent := f.request(t, http.MethodPost, "/api/v1/decoys", f.admin, store.DecoyInput{
		NodeID: "edge-01", Transport: "agent", Label: "Agent only", Body: "synthetic-only", MediaType: "text/plain", Discoverable: true,
	})
	if agent.Code != http.StatusUnprocessableEntity {
		t.Fatalf("agent decoy exposed in HTTP discovery: %d %s", agent.Code, agent.Body.String())
	}
}

func TestAgentDecoyOutcomeTracksActualReplyAndPreservesFirstAttempt(t *testing.T) {
	f := newControlFixture(t)
	ctx := context.Background()
	decoy, err := f.server.Store.CreateDecoy(ctx, store.DecoyInput{NodeID: "edge-01", Transport: "agent", Label: "Agent attachment", Body: "synthetic-only", MediaType: "text/plain"})
	if err != nil {
		t.Fatal(err)
	}
	first := insider.Action{EventID: uuid.NewString(), AgentID: "outcome-agent", Principal: "ci", ExecutionID: uuid.NewString(), Action: "read", Resource: decoy.Locator, DecoyLocator: decoy.Locator, Decoy: true, ObservedAt: model.Epoch(time.Now())}
	access := func(action insider.Action, status int) {
		t.Helper()
		response := f.request(t, http.MethodPost, "/internal/v1/agent-actions", f.node, action)
		var result struct {
			Reply model.Reply `json:"reply"`
		}
		if response.Code != http.StatusAccepted || json.Unmarshal(response.Body.Bytes(), &result) != nil || result.Reply.Status != status {
			t.Fatalf("agent reply: %d %s", response.Code, response.Body.String())
		}
	}
	access(first, http.StatusOK)
	access(first, http.StatusOK)
	if err := f.server.Store.ChangeDecoy(ctx, decoy.ID, "revoke", 1); err != nil {
		t.Fatal(err)
	}
	access(first, http.StatusNotFound)
	denied := first
	denied.EventID = uuid.NewString()
	access(denied, http.StatusNotFound)
	items, err := f.server.Store.ListDecoys(ctx, "edge-01")
	if err != nil || len(items) != 1 || items[0].Hits != 2 || items[0].ResolvedHits != 1 || items[0].UnavailableHits != 1 || items[0].UnknownOutcomeHits != 0 {
		t.Fatalf("agent retry changed first outcome: %+v %v", items, err)
	}
	hits := f.request(t, http.MethodGet, "/api/v1/decoys/"+decoy.ID+"/hits", f.admin, nil)
	if hits.Code != http.StatusOK || !strings.Contains(hits.Body.String(), `"outcome":"resolved"`) || !strings.Contains(hits.Body.String(), `"outcome":"unavailable"`) || !strings.Contains(hits.Body.String(), `"method":"READ"`) {
		t.Fatal(hits.Code, hits.Body.String())
	}
	if _, err := f.server.Store.DB.ExecContext(ctx, "DELETE FROM decoy_hit_outcomes WHERE event_id=?", first.EventID); err != nil {
		t.Fatal(err)
	}
	access(first, http.StatusNotFound)
	items, err = f.server.Store.ListDecoys(ctx, "edge-01")
	if err != nil || items[0].UnknownOutcomeHits != 1 || items[0].UnavailableHits != 1 || items[0].ResolvedHits != 0 {
		t.Fatalf("retry inferred a legacy outcome: %+v %v", items, err)
	}
}

func TestManagedDecoyLifecycleAcrossTransports(t *testing.T) {
	for _, transport := range []string{"http", "agent"} {
		t.Run(transport, func(t *testing.T) {
			f := newControlFixture(t)
			ctx := context.Background()
			created := f.request(t, "POST", "/api/v1/decoys", f.admin, store.DecoyInput{NodeID: "edge-01", Transport: transport, Label: "Synthetic account", Body: "synthetic-only", MediaType: "text/plain"})
			if created.Code != 201 {
				t.Fatal(created.Code, created.Body.String())
			}
			var decoy store.Decoy
			if err := json.Unmarshal(created.Body.Bytes(), &decoy); err != nil {
				t.Fatal(err)
			}
			var events []string
			access := func(locator string, eventID uuid.UUID) model.Reply {
				var reply model.Reply
				if transport == "http" {
					obs := model.Observation{EventID: eventID, SensorID: "edge-01-http", SessionKey: strings.Repeat("a", 64), PeerRef: strings.Repeat("b", 24), Transport: "http", Target: "managed_decoy", Method: "GET", DecoyLocator: locator, Respond: true, Signals: []model.Signal{}}
					response := f.request(t, "POST", "/internal/v1/interact", f.node, obs)
					if response.Code != 200 {
						t.Fatal(response.Code, response.Body.String())
					}
					if err := json.Unmarshal(response.Body.Bytes(), &reply); err != nil {
						t.Fatal(err)
					}
				} else {
					action := insider.Action{EventID: eventID.String(), AgentID: "ci-agent", Principal: "ci", ExecutionID: uuid.NewString(), Action: "read", Resource: locator, Decoy: true, DecoyLocator: locator, ObservedAt: model.Epoch(time.Now())}
					action.ExecutionID = "6386e369-9e8d-452a-87ed-b29d450b155d"
					response := f.request(t, "POST", "/internal/v1/agent-actions", f.node, action)
					if response.Code != 202 {
						t.Fatal(response.Code, response.Body.String())
					}
					var result struct {
						Reply model.Reply `json:"reply"`
					}
					if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
						t.Fatal(err)
					}
					reply = result.Reply
				}
				return reply
			}
			first := uuid.New()
			events = append(events, first.String())
			if reply := access(decoy.Locator, first); reply.Status != 200 || reply.Body != "synthetic-only" {
				t.Fatalf("active: %+v", reply)
			}
			if response := f.request(t, "POST", "/api/v1/decoys/"+decoy.ID+"/rotate", f.admin, map[string]int{"expected_version": 1}); response.Code != 200 {
				t.Fatal(response.Code, response.Body.String())
			}
			if reply := access(decoy.Locator, first); reply.Status != 404 {
				t.Fatalf("cached reply bypassed rotation: %+v", reply)
			}
			old := uuid.New()
			events = append(events, old.String())
			if reply := access(decoy.Locator, old); reply.Status != 404 {
				t.Fatal("retired locator active")
			}
			list, err := f.server.Store.ListDecoys(ctx, "")
			if err != nil {
				t.Fatal(err)
			}
			current := list[0]
			active := uuid.New()
			events = append(events, active.String())
			if reply := access(current.Locator, active); reply.Status != 200 {
				t.Fatal("new locator inactive")
			}
			if response := f.request(t, "POST", "/api/v1/decoys/"+decoy.ID+"/revoke", f.admin, map[string]int{"expected_version": 1}); response.Code != 409 {
				t.Fatal("stale lifecycle version accepted")
			}
			if response := f.request(t, "POST", "/api/v1/decoys/"+decoy.ID+"/revoke", f.admin, map[string]int{"expected_version": 2}); response.Code != 200 {
				t.Fatal(response.Code)
			}
			revoked := uuid.New()
			events = append(events, revoked.String())
			if reply := access(current.Locator, revoked); reply.Status != 404 {
				t.Fatal("revoked locator active")
			}
			for i := 0; i < 2; i++ {
				if response := f.request(t, "DELETE", "/api/v1/decoys/"+decoy.ID, f.admin, map[string]int{"expected_version": 3}); response.Code != 200 {
					t.Fatal(response.Code, response.Body.String())
				}
			}
			deleted := uuid.New()
			events = append(events, deleted.String())
			if reply := access(current.Locator, deleted); reply.Status != 404 {
				t.Fatal("deleted locator active")
			}
			for i, disposition := range []string{"benign", "malicious"} {
				if response := f.request(t, "PUT", "/api/v1/decoy-hits/"+events[i], f.admin, map[string]string{"disposition": disposition}); response.Code != 200 {
					t.Fatal(response.Code, response.Body.String())
				}
			}
			list, err = f.server.Store.ListDecoys(ctx, "")
			if err != nil {
				t.Fatal(err)
			}
			final := list[0]
			if final.Hits != 5 || final.UnknownHits != 3 || final.ClassifiedHits != 2 || final.NormalTouchRatio == nil || *final.NormalTouchRatio != 0.5 || final.Status != "deleted" || final.Body != "" {
				t.Fatalf("lifecycle/statistics: %+v", final)
			}
		})
	}
}

func TestConnectorAndReplayRequireIndependentApproval(t *testing.T) {
	f := newControlFixture(t)
	f.server.Config.ApproverToken = strings.Repeat("r", 48)
	id := uuid.NewString()
	response := f.request(t, "PUT", "/api/v1/connectors/"+id, f.admin, notify.Input{Label: "SIEM", URL: "https://siem.example/events", Secret: strings.Repeat("s", 48)})
	if response.Code != 200 {
		t.Fatal(response.Code, response.Body.String())
	}
	path := "/api/v1/approvals/connectors/" + id + "/approve"
	if response := f.request(t, "POST", path, f.admin, map[string]int{"expected_version": 1}); response.Code != 401 {
		t.Fatal("operator approved own connector")
	}
	if response := f.request(t, "POST", path, f.server.Config.ApproverToken, map[string]int{"expected_version": 1}); response.Code != 200 {
		t.Fatal(response.Code, response.Body.String())
	}
	ctx := context.Background()
	if err := f.server.Store.EnqueueNotification(ctx, "event-approval", "alert.raised", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := f.server.Store.DB.ExecContext(ctx, "UPDATE notification_deliveries SET status='dead_letter' WHERE event_id='event-approval'"); err != nil {
		t.Fatal(err)
	}
	delivery := id + ":event-approval"
	if response := f.request(t, "POST", "/api/v1/deliveries/"+delivery+"/replay", f.admin, nil); response.Code != 200 {
		t.Fatal(response.Code)
	}
	approvals := f.request(t, "GET", "/api/v1/approvals", f.server.Config.ApproverToken, nil)
	if approvals.Code != 200 || !strings.Contains(approvals.Body.String(), delivery) {
		t.Fatal("replay request absent from approvals", approvals.Body.String())
	}
	reject := fmt.Sprintf("/api/v1/approvals/deliveries/%s/reject", delivery)
	if response := f.request(t, "POST", reject, f.server.Config.ApproverToken, nil); response.Code != 200 {
		t.Fatal(response.Code, response.Body.String())
	}
	jobs, err := f.server.Notifications.Deliveries(ctx)
	if err != nil || jobs[0].Status != "dead_letter" {
		t.Fatal(jobs, err)
	}
}
