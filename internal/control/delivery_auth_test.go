package control

import (
	"context"
	"database/sql"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/nodes"
	"github.com/Coff0xc/agentharbor/internal/store"

	"github.com/google/uuid"
)

func seedDeliveryHit(t *testing.T, fixture *controlFixture, nodeID string) string {
	t.Helper()
	ctx := context.Background()
	decoy, err := fixture.server.Store.CreateDecoy(ctx, store.DecoyInput{
		NodeID: nodeID, Transport: "http", Label: "config", Body: "synthetic", MediaType: "text/plain",
	})
	if err != nil {
		t.Fatal(err)
	}
	event := uuid.NewString()
	if err := fixture.server.Store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO decoy_hits(event_id,decoy_id,generation,disposition,created) VALUES(?,?,?,?,?)",
			event, decoy.ID, 1, "malicious", model.Epoch(time.Now())); err != nil {
			return err
		}
		return fixture.server.Store.RecordDecoyOutcomeTx(ctx, tx, event, "resolved", "generated", "GET")
	}); err != nil {
		t.Fatal(err)
	}
	return event
}

func deploymentValueFrom(t *testing.T, raw, key string) string {
	t.Helper()
	for _, line := range strings.Split(raw, "\n") {
		if value, found := strings.CutPrefix(line, key+"="); found {
			return value
		}
	}
	t.Fatalf("%s missing from deployment environment", key)
	return ""
}

func TestDeliveryReceiptRequiresNodeAuthentication(t *testing.T) {
	fixture := newControlFixture(t)
	event := seedDeliveryHit(t, fixture, "edge-01")
	response := fixture.request(t, http.MethodPost, "/internal/v1/delivery", "", map[string]string{
		"event_id": event, "delivery_state": "write_succeeded",
	})
	if response.Code != http.StatusUnauthorized && response.Code != http.StatusForbidden {
		t.Fatalf("unauthenticated receipt accepted: %d %s", response.Code, response.Body.String())
	}
	var state string
	if err := fixture.server.Store.DB.QueryRow("SELECT delivery_state FROM decoy_hit_outcomes WHERE event_id=?", event).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "generated" {
		t.Fatalf("unauthenticated request advanced state to %s", state)
	}
}

func TestDeliveryReceiptRejectsForeignNodeEvent(t *testing.T) {
	fixture := newControlFixture(t)
	event := seedDeliveryHit(t, fixture, "edge-01")
	created, err := fixture.server.Registry.Create(context.Background(), nodes.CreateInput{ID: "edge-02", Label: "Edge two", ControlURL: "https://hub.example"})
	if err != nil {
		t.Fatal(err)
	}
	token := deploymentValueFrom(t, created["deployment_env"].(string), "TRAP_SENSOR_TOKEN")
	response := fixture.request(t, http.MethodPost, "/internal/v1/delivery", token, map[string]string{
		"event_id": event, "delivery_state": "write_succeeded",
	})
	if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "delivery_not_owned") {
		t.Fatalf("foreign node receipt accepted: %d %s", response.Code, response.Body.String())
	}
	var state string
	if err := fixture.server.Store.DB.QueryRow("SELECT delivery_state FROM decoy_hit_outcomes WHERE event_id=?", event).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "generated" {
		t.Fatalf("foreign node advanced state to %s", state)
	}
}

func TestDeliveryReceiptRejectsIllegalStateAndIgnoresReplay(t *testing.T) {
	fixture := newControlFixture(t)
	event := seedDeliveryHit(t, fixture, "edge-01")
	for _, state := range []string{"teleported", "generated", "unknown", ""} {
		response := fixture.request(t, http.MethodPost, "/internal/v1/delivery", fixture.node, map[string]string{
			"event_id": event, "delivery_state": state,
		})
		if response.Code != http.StatusUnprocessableEntity {
			t.Fatalf("illegal state %q accepted: %d %s", state, response.Code, response.Body.String())
		}
	}
	first := fixture.request(t, http.MethodPost, "/internal/v1/delivery", fixture.node, map[string]string{
		"event_id": event, "delivery_state": "write_succeeded",
	})
	if first.Code != http.StatusAccepted || !strings.Contains(first.Body.String(), `"updated":true`) {
		t.Fatalf("valid receipt: %d %s", first.Code, first.Body.String())
	}
	replay := fixture.request(t, http.MethodPost, "/internal/v1/delivery", fixture.node, map[string]string{
		"event_id": event, "delivery_state": "write_succeeded",
	})
	if replay.Code != http.StatusAccepted || !strings.Contains(replay.Body.String(), `"updated":false`) {
		t.Fatalf("replayed receipt counted twice: %d %s", replay.Code, replay.Body.String())
	}
}
