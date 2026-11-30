package control

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/evidence"
	"github.com/Coff0xc/agentharbor/internal/insider"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/google/uuid"
)

func TestAgentHistoricalEvidenceRejectsBindingMismatch(t *testing.T) {
	for _, kind := range []string{"event_id", "sensor_id", "protocol"} {
		t.Run(kind, func(t *testing.T) {
			fixture := newControlFixture(t)
			key, err := fixture.server.Registry.EvidenceKey(context.Background(), "edge-01")
			if err != nil {
				t.Fatal(err)
			}
			// Agent input accepts uppercase UUIDs; bind UUID identity without
			// rejecting that existing representation after a successful ingest.
			action := insider.Action{EventID: strings.ToUpper(uuid.NewString()), AgentID: "binding-agent", Principal: "svc", Action: "read", Resource: "/srv/app", ObservedAt: model.Epoch(time.Now())}
			if response := fixture.request(t, http.MethodPost, "/internal/v1/agent-actions", fixture.node, action); response.Code != http.StatusAccepted {
				t.Fatal(response.Body.String())
			}
			path := "/api/v1/agent-events/" + action.EventID + "/evidence"
			if response := fixture.request(t, http.MethodPost, path, fixture.admin, nil); response.Code != http.StatusOK {
				t.Fatalf("valid Agent evidence rejected: %d", response.Code)
			}
			eventID, sensorID, protocol := uuid.MustParse(action.EventID), "edge-01-agent", "agent"
			switch kind {
			case "event_id":
				eventID = uuid.New()
			case "sensor_id":
				sensorID = "other-agent"
			case "protocol":
				sensorID, protocol = "edge-01-http", "http"
			}
			sealed, err := evidence.Capture(key, "192.0.2.63", protocol, "misbound synthetic evidence", "synthetic", eventID, sensorID, nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := fixture.server.Store.DB.Exec("UPDATE agent_events SET evidence=? WHERE id=?", sealed, action.EventID); err != nil {
				t.Fatal(err)
			}
			response := fixture.request(t, http.MethodPost, path, fixture.admin, nil)
			if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), "evidence_integrity_failed") || strings.Contains(response.Body.String(), "misbound") {
				t.Fatalf("mismatched Agent evidence escaped: %d %s", response.Code, response.Body.String())
			}
		})
	}
}
