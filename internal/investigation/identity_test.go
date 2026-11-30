package investigation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Coff0xc/agentharbor/internal/evidence"
	"github.com/Coff0xc/agentharbor/internal/nodes"
	"github.com/Coff0xc/agentharbor/internal/privacy"

	"github.com/google/uuid"
)

type identityFixture struct {
	*assessmentFixture
	key string
}

func newIdentityFixture(t *testing.T) *identityFixture {
	t.Helper()
	fixture := newAssessmentFixture(t)
	registry, err := nodes.New(fixture.database, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.Create(context.Background(), nodes.CreateInput{
		ID: "lab", Label: "Lab", ControlURL: "https://control.example.test",
	}); err != nil {
		t.Fatal(err)
	}
	key, err := registry.EvidenceKey(context.Background(), "lab")
	if err != nil {
		t.Fatal(err)
	}
	fixture.service.Nodes, fixture.engine.NodeID = registry, "lab"
	return &identityFixture{assessmentFixture: fixture, key: key}
}

func (fixture *identityFixture) capture(t *testing.T, peer string) string {
	t.Helper()
	observation := fixture.obs
	observation.EventID, observation.Target = uuid.New(), "root"
	var err error
	observation.Evidence, err = evidence.Capture(fixture.key, peer, "http", "sensitive observation summary", "retained input", observation.EventID, observation.SensorID, nil)
	if err != nil {
		t.Fatal(err)
	}
	sourceRef := privacy.Digest("synthetic-source-key", "source-v1:"+peer, 32)
	reply, err := fixture.engine.Interact(context.Background(), observation, sourceRef)
	if err != nil {
		t.Fatal(err)
	}
	fixture.id = reply.SessionID
	return observation.EventID.String()
}

func TestSourceIdentityReadsOneRepresentativePerSourceAndAudits(t *testing.T) {
	fixture := newIdentityFixture(t)
	old := fixture.capture(t, "198.51.100.8")
	other := fixture.capture(t, "2001:db8::8")
	latest := fixture.capture(t, "198.51.100.8")
	// The identity view must not decrypt unrelated older observations.
	if _, err := fixture.database.DB.Exec("UPDATE event_evidence SET sealed='invalid-old-evidence' WHERE event_id=?", old); err != nil {
		t.Fatal(err)
	}
	result, err := fixture.service.SourceIdentity(context.Background(), fixture.id)
	if err != nil {
		t.Fatal(err)
	}
	if result.SessionID != fixture.id || result.Status != "available" || len(result.Items) != 2 || result.Truncated || result.Limit != 8 {
		t.Fatalf("unexpected identity result: %+v", result)
	}
	first, second := result.Items[0], result.Items[1]
	if first.EventID != latest || first.Seq != 3 || first.PeerIP != "198.51.100.8" ||
		second.EventID != other || second.Seq != 2 || second.PeerIP != "2001:db8::8" {
		t.Fatalf("source representatives do not match retained evidence: %+v", result.Items)
	}
	for _, item := range result.Items {
		if item.NodeID != "lab" || item.SensorID != "lab-http" || item.Protocol != "http" ||
			item.ObservedAt <= 0 || item.ReceivedAt <= 0 || item.SourceRef != privacy.Digest("synthetic-source-key", "source-v1:"+item.PeerIP, 32) {
			t.Fatalf("incomplete source provenance: %+v", item)
		}
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"sensitive observation summary", "retained input", "input_sha256", "terminal", "sealed"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("identity endpoint exposed unrelated evidence field %q", secret)
		}
	}
	entries, err := fixture.database.AuditEntries(context.Background())
	if err != nil || len(entries) == 0 || entries[0]["action"] != "source_identity_accessed" {
		t.Fatalf("identity access was not audited: %v", err)
	}
	var detail map[string]any
	if err := json.Unmarshal([]byte(entries[0]["detail"].(string)), &detail); err != nil {
		t.Fatal(err)
	}
	if detail["session_id"] != fixture.id || detail["count"] != float64(2) || detail["truncated"] != false || len(detail) != 3 {
		t.Fatalf("unexpected audit detail: %+v", detail)
	}
	if ok, err := fixture.database.VerifyAudit(context.Background()); err != nil || !ok {
		t.Fatalf("audit integrity failed: %v", err)
	}
}

func TestSourceIdentityBoundsSourcesWithoutDecryptingTruncatedEvidence(t *testing.T) {
	fixture := newIdentityFixture(t)
	var oldest string
	for index := 1; index <= 9; index++ {
		id := fixture.capture(t, fmt.Sprintf("198.51.100.%d", index))
		if index == 1 {
			oldest = id
		}
	}
	if _, err := fixture.database.DB.Exec("UPDATE event_evidence SET sealed='invalid-truncated-evidence' WHERE event_id=?", oldest); err != nil {
		t.Fatal(err)
	}
	result, err := fixture.service.SourceIdentity(context.Background(), fixture.id)
	if err != nil || result.Status != "available" || !result.Truncated || len(result.Items) != sourceIdentityLimit {
		t.Fatalf("source bound failed: %+v %v", result, err)
	}
	for index, item := range result.Items {
		if item.Seq != 9-index {
			t.Fatalf("non-deterministic representative order: %+v", result.Items)
		}
	}
}

func TestSourceIdentityDistinguishesUnavailableMissingAndCanceled(t *testing.T) {
	fixture := newAssessmentFixture(t)
	fixture.interact(t, "root")
	result, err := fixture.service.SourceIdentity(context.Background(), fixture.id)
	if err != nil || result.Status != "unavailable" || result.Items == nil || len(result.Items) != 0 || result.Truncated {
		t.Fatalf("empty evidence was misrepresented: %+v %v", result, err)
	}
	if _, err := fixture.service.SourceIdentity(context.Background(), uuid.NewString()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing session did not return not found: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := fixture.service.SourceIdentity(ctx, fixture.id); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation was not propagated: %v", err)
	}
	var attempts int
	if err := fixture.database.DB.QueryRow("SELECT COUNT(*) FROM audit WHERE action='source_identity_accessed'").Scan(&attempts); err != nil || attempts != 1 {
		t.Fatalf("unexpected access audit count=%d err=%v", attempts, err)
	}
}

func TestSourceIdentityFailsClosedOnInvalidEvidenceAndKeepsAudit(t *testing.T) {
	for _, test := range []string{"ciphertext", "event", "sensor", "protocol", "owner", "key"} {
		t.Run(test, func(t *testing.T) {
			fixture := newIdentityFixture(t)
			id := fixture.capture(t, "203.0.113.9")
			switch test {
			case "ciphertext":
				if _, err := fixture.database.DB.Exec("UPDATE event_evidence SET sealed='invalid-evidence' WHERE event_id=?", id); err != nil {
					t.Fatal(err)
				}
			case "key":
				if _, err := fixture.service.Nodes.RotateEvidenceKey(context.Background(), "lab", 1); err != nil {
					t.Fatal(err)
				}
				if _, err := fixture.database.DB.Exec("UPDATE node_evidence_key_history SET wrapped_key='invalid' WHERE node_id='lab'"); err != nil {
					t.Fatal(err)
				}
			default:
				eventID, sensorID, protocol := uuid.MustParse(id), "lab-http", "http"
				if test == "event" {
					eventID = uuid.New()
				}
				if test == "sensor" {
					sensorID = "other-http"
				}
				if test == "protocol" {
					protocol = "ssh"
				}
				if test == "owner" {
					sensorID = "other-http"
					if _, err := fixture.database.DB.Exec("UPDATE sessions SET sensor_id=? WHERE id=?", sensorID, fixture.id); err != nil {
						t.Fatal(err)
					}
				}
				sealed, err := evidence.Capture(fixture.key, "203.0.113.9", protocol, "summary", "input", eventID, sensorID, nil)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := fixture.database.DB.Exec("UPDATE event_evidence SET sealed=? WHERE event_id=?", sealed, id); err != nil {
					t.Fatal(err)
				}
			}
			result, err := fixture.service.SourceIdentity(context.Background(), fixture.id)
			if err == nil || result.Status != "" || len(result.Items) != 0 {
				t.Fatalf("corrupt evidence returned attribution: %+v %v", result, err)
			}
			entries, err := fixture.database.AuditEntries(context.Background())
			if err != nil || len(entries) == 0 || entries[0]["action"] != "source_identity_accessed" {
				t.Fatalf("failed identity access was not audited: %v", err)
			}
			if strings.Contains(entries[0]["detail"].(string), "203.0.113.9") {
				t.Fatal("audit exposed the source address")
			}
		})
	}
}

func TestSourceIdentityNeverReturnsPartialResults(t *testing.T) {
	fixture := newIdentityFixture(t)
	broken := fixture.capture(t, "203.0.113.10")
	fixture.capture(t, "203.0.113.11")
	if _, err := fixture.database.DB.Exec("UPDATE event_evidence SET sealed='invalid-evidence' WHERE event_id=?", broken); err != nil {
		t.Fatal(err)
	}
	result, err := fixture.service.SourceIdentity(context.Background(), fixture.id)
	if err == nil || result.Status != "" || len(result.Items) != 0 {
		t.Fatalf("failed source read returned partial identities: %+v %v", result, err)
	}
}
