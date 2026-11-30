package control

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/Coff0xc/agentharbor/internal/evidence"
	"github.com/Coff0xc/agentharbor/internal/investigation"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/privacy"

	"github.com/google/uuid"
)

func TestSourceIdentityRequiresAuditedAdminPostAndPreservesDefaultPrivacy(t *testing.T) {
	fixture := newControlFixture(t)
	identity, found, err := fixture.server.Registry.Authenticate(context.Background(), fixture.node)
	if err != nil || !found {
		t.Fatalf("node identity: %v", err)
	}
	const peer = "198.51.100.47"
	observation := model.Observation{
		EventID: uuid.New(), SensorID: "edge-01-http", SessionKey: strings.Repeat("1", 64), PeerRef: strings.Repeat("2", 24),
		Transport: "http", Target: "root", Method: "GET", Signals: []model.Signal{}, Respond: true,
	}
	observation.Evidence, err = evidence.Capture(identity.EvidenceKey, peer, "http", "GET /", "private original input", observation.EventID, observation.SensorID, nil)
	if err != nil {
		t.Fatal(err)
	}
	response := fixture.request(t, http.MethodPost, "/internal/v1/interact", fixture.node, observation)
	if response.Code != http.StatusOK {
		t.Fatalf("ingest: %d %s", response.Code, response.Body.String())
	}
	var reply model.Reply
	if err := json.Unmarshal(response.Body.Bytes(), &reply); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/sessions/" + reply.SessionID + "/source-identity"
	for _, token := range []string{"", fixture.node} {
		response = fixture.request(t, http.MethodPost, path, token, nil)
		if response.Code != http.StatusUnauthorized || strings.Contains(response.Body.String(), peer) {
			t.Fatalf("unauthorized identity read returned %d", response.Code)
		}
	}
	response = fixture.request(t, http.MethodGet, path, fixture.admin, nil)
	if response.Code < 400 || strings.Contains(response.Body.String(), peer) {
		t.Fatalf("GET exposed source identity: %d", response.Code)
	}
	response = fixture.request(t, http.MethodPost, path, fixture.admin, nil)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("protected identity read: %d %s", response.Code, response.Body.String())
	}
	var result investigation.SourceIdentityResult
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Status != "available" || len(result.Items) != 1 || result.Items[0].PeerIP != peer ||
		result.Items[0].SourceRef != privacy.Digest(fixture.config.PrivacyKey, "source-v1:"+peer, 32) {
		t.Fatalf("identity differs from authenticated observation: %+v", result)
	}
	for _, url := range []string{"/api/v1/sessions", "/api/v1/sessions/" + reply.SessionID, "/api/v1/sessions/" + reply.SessionID + "/analysis", "/api/v1/events/export", "/api/v1/audit"} {
		response = fixture.request(t, http.MethodGet, url, fixture.admin, nil)
		if response.Code != http.StatusOK || strings.Contains(response.Body.String(), peer) {
			t.Fatalf("default view %s exposed source address or failed: %d", url, response.Code)
		}
	}
	var attempts int
	if err := fixture.server.Store.DB.QueryRow("SELECT COUNT(*) FROM audit WHERE action='source_identity_accessed'").Scan(&attempts); err != nil || attempts != 1 {
		t.Fatalf("unauthorized reads were treated as evidence access: count=%d err=%v", attempts, err)
	}
	if _, err := fixture.server.Store.DB.Exec("UPDATE event_evidence SET sealed='corrupt' WHERE event_id=?", observation.EventID.String()); err != nil {
		t.Fatal(err)
	}
	response = fixture.request(t, http.MethodPost, path, fixture.admin, nil)
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), "evidence_integrity_failed") || strings.Contains(response.Body.String(), peer) {
		t.Fatalf("damaged evidence was not rejected: %d %s", response.Code, response.Body.String())
	}
	if _, err := fixture.server.Store.DB.Exec("DELETE FROM event_evidence WHERE event_id=?", observation.EventID.String()); err != nil {
		t.Fatal(err)
	}
	response = fixture.request(t, http.MethodPost, path, fixture.admin, nil)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"status":"unavailable"`) || !strings.Contains(response.Body.String(), `"items":[]`) {
		t.Fatalf("missing evidence was not explicit: %d %s", response.Code, response.Body.String())
	}
	for _, item := range []struct {
		id   string
		code int
	}{{"not-a-session", http.StatusUnprocessableEntity}, {uuid.NewString(), http.StatusNotFound}} {
		response = fixture.request(t, http.MethodPost, "/api/v1/sessions/"+item.id+"/source-identity", fixture.admin, nil)
		if response.Code != item.code {
			t.Fatalf("invalid or missing session status: got=%d want=%d", response.Code, item.code)
		}
	}
}
