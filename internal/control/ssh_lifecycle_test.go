package control

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/canonical"
	"github.com/Coff0xc/agentharbor/internal/evidence"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/privacy"
	"github.com/Coff0xc/agentharbor/internal/store"

	"github.com/google/uuid"
)

func controlLifecycleObservation(t *testing.T, fixture *controlFixture, peer, connectionID, stage string) model.Observation {
	t.Helper()
	identity, found, err := fixture.server.Registry.Authenticate(context.Background(), fixture.node)
	if err != nil || !found {
		t.Fatalf("node identity: %v", err)
	}
	phase := &model.SSHLifecycle{ConnectionID: connectionID, Stage: stage}
	if stage == "authenticated" {
		phase.DurationMS, phase.AuthAttempts = 10, 1
		phase.HandshakeComplete, phase.Authenticated = true, true
	}
	if stage == "closed" {
		phase.DurationMS, phase.AuthAttempts = 20, 1
		phase.HandshakeComplete, phase.Authenticated, phase.Reason = true, true, "client_closed"
		phase.Commands = 2
	}
	observation := model.Observation{EventID: uuid.New(), SensorID: identity.ID + "-ssh", SessionKey: privacy.Digest("test", connectionID, 64),
		PeerRef: privacy.Digest("test", peer, 24), Transport: "ssh", Target: "ssh_connection", Method: "SSH", Lifecycle: phase, Signals: []model.Signal{}}
	raw, err := canonical.Marshal(phase)
	if err != nil {
		t.Fatal(err)
	}
	observation.Evidence, err = evidence.Capture(identity.EvidenceKey, peer, "ssh", "SSH connection "+stage, string(raw), observation.EventID, observation.SensorID, nil)
	if err != nil {
		t.Fatal(err)
	}
	return observation
}

func TestSSHLifecycleIngressAuditIntegrityAndCounterIsolation(t *testing.T) {
	fixture := newControlFixture(t)
	peer, connectionID := "198.51.100.63", uuid.NewString()
	connected := controlLifecycleObservation(t, fixture, peer, connectionID, "connected")
	for _, token := range []string{"", fixture.admin} {
		response := fixture.request(t, http.MethodPost, "/internal/v1/interact", token, connected)
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("unauthorized lifecycle ingress: %d", response.Code)
		}
	}
	for _, phase := range []string{"closed", "connected", "authenticated"} {
		observation := connected
		if phase != "connected" {
			observation = controlLifecycleObservation(t, fixture, peer, connectionID, phase)
		}
		for retry := 0; retry < 2; retry++ {
			response := fixture.request(t, http.MethodPost, "/internal/v1/interact", fixture.node, observation)
			if response.Code != http.StatusOK {
				t.Fatalf("ingest %s retry=%d: %d %s", phase, retry, response.Code, response.Body.String())
			}
			var reply model.Reply
			if err := json.Unmarshal(response.Body.Bytes(), &reply); err != nil || reply.Validate() != nil || reply.SessionID != "" {
				t.Fatalf("lifecycle reply changed session contract: %+v %v", reply, err)
			}
		}
	}
	response := fixture.request(t, http.MethodGet, "/api/v1/ssh-connections", fixture.admin, nil)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), peer) || strings.Contains(response.Body.String(), connected.Evidence) {
		t.Fatalf("list failed or exposed evidence: %d %s", response.Code, response.Body.String())
	}
	var listed struct {
		Items []store.SSHConnection `json:"items"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &listed); err != nil || len(listed.Items) != 1 || listed.Items[0].Stage != "closed" || listed.Items[0].Commands != 2 || listed.Items[0].PhaseMissing {
		t.Fatalf("lifecycle list: %+v %v", listed, err)
	}
	for _, table := range []string{"events", "sessions"} {
		var count int
		if err := fixture.server.Store.DB.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&count); err != nil || count != 0 {
			t.Fatalf("lifecycle changed %s counter: %d %v", table, count, err)
		}
	}
	path := "/api/v1/ssh-connections/" + connectionID + "/evidence"
	for _, token := range []string{"", fixture.node} {
		if response := fixture.request(t, http.MethodPost, path, token, nil); response.Code != http.StatusUnauthorized || strings.Contains(response.Body.String(), peer) {
			t.Fatalf("unauthorized evidence read: %d", response.Code)
		}
	}
	if response := fixture.request(t, http.MethodGet, path, fixture.admin, nil); response.Code < 400 {
		t.Fatalf("GET read private evidence: %d", response.Code)
	}
	response = fixture.request(t, http.MethodPost, path, fixture.admin, nil)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || !strings.Contains(response.Body.String(), peer) || !strings.Contains(response.Body.String(), `"lifecycle"`) {
		t.Fatalf("audited evidence read failed: %d %s", response.Code, response.Body.String())
	}
	var details struct {
		Connection store.SSHConnection `json:"connection"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &details); err != nil || !reflect.DeepEqual(details.Connection, listed.Items[0]) {
		t.Fatalf("evidence connection differs from list: got=%+v list=%+v err=%v", details.Connection, listed.Items[0], err)
	}
	var audits int
	if err := fixture.server.Store.DB.QueryRow("SELECT COUNT(*) FROM audit WHERE action='ssh_connection_evidence_accessed'").Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("audit count=%d err=%v", audits, err)
	}
	if _, err := fixture.server.Store.DB.Exec("UPDATE ssh_lifecycle SET sealed='corrupt' WHERE id=?", connected.EventID.String()); err != nil {
		t.Fatal(err)
	}
	response = fixture.request(t, http.MethodPost, path, fixture.admin, nil)
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), "evidence_integrity_failed") || strings.Contains(response.Body.String(), peer) {
		t.Fatalf("corrupt evidence exposed partial data: %d %s", response.Code, response.Body.String())
	}
	if err := fixture.server.Store.DB.QueryRow("SELECT COUNT(*) FROM audit WHERE action='ssh_connection_evidence_accessed'").Scan(&audits); err != nil || audits != 2 {
		t.Fatalf("failed evidence read was not audited first: %d %v", audits, err)
	}
	if valid, err := fixture.server.Store.VerifyAudit(context.Background()); err != nil || !valid {
		t.Fatalf("audit chain: %v", err)
	}
}

func TestSSHLifecycleRejectsUnboundEvidenceOwnershipAndConflictingPhases(t *testing.T) {
	fixture := newControlFixture(t)
	observation := controlLifecycleObservation(t, fixture, "198.51.100.64", uuid.NewString(), "connected")
	for _, change := range []struct {
		mutate func(*model.Observation)
		status int
	}{
		{func(o *model.Observation) { o.Evidence = "" }, http.StatusBadRequest},
		{func(o *model.Observation) { o.SensorID = "foreign-ssh" }, http.StatusForbidden},
		{func(o *model.Observation) { o.EventID = uuid.New() }, http.StatusBadRequest},
		{func(o *model.Observation) { o.Lifecycle.Stage, o.Lifecycle.Reason = "closed", "client_closed" }, http.StatusBadRequest},
	} {
		copy := observation
		metadata := *observation.Lifecycle
		copy.Lifecycle = &metadata
		change.mutate(&copy)
		response := fixture.request(t, http.MethodPost, "/internal/v1/interact", fixture.node, copy)
		if response.Code != change.status {
			t.Fatalf("invalid envelope accepted: got=%d want=%d %s", response.Code, change.status, response.Body.String())
		}
	}
	if response := fixture.request(t, http.MethodPost, "/internal/v1/interact", fixture.node, observation); response.Code != http.StatusOK {
		t.Fatalf("initial ingress: %d %s", response.Code, response.Body.String())
	}
	duplicatePhase := controlLifecycleObservation(t, fixture, "198.51.100.64", observation.Lifecycle.ConnectionID, "connected")
	if response := fixture.request(t, http.MethodPost, "/internal/v1/interact", fixture.node, duplicatePhase); response.Code != http.StatusConflict {
		t.Fatalf("duplicate phase accepted: %d %s", response.Code, response.Body.String())
	}
	foreignPeer := controlLifecycleObservation(t, fixture, "198.51.100.65", observation.Lifecycle.ConnectionID, "closed")
	if response := fixture.request(t, http.MethodPost, "/internal/v1/interact", fixture.node, foreignPeer); response.Code != http.StatusConflict {
		t.Fatalf("source substitution accepted: %d %s", response.Code, response.Body.String())
	}
	fixture.server.Config.SSHLifecycleMaxEvents = 1
	fixture.server.Config.SSHLifecycleMaxEventsPerNode = 1
	if response := fixture.request(t, http.MethodPost, "/internal/v1/interact", fixture.node, observation); response.Code != http.StatusOK {
		t.Fatalf("full capacity rejected exact retry: %d", response.Code)
	}
	another := controlLifecycleObservation(t, fixture, "198.51.100.64", uuid.NewString(), "connected")
	if response := fixture.request(t, http.MethodPost, "/internal/v1/interact", fixture.node, another); response.Code != http.StatusServiceUnavailable {
		t.Fatalf("capacity ignored: %d", response.Code)
	}
	for _, path := range []string{"?limit=0", "?offset=-1", "?node_id=bad/value", "?source_filter=unknown"} {
		if response := fixture.request(t, http.MethodGet, "/api/v1/ssh-connections"+path, fixture.admin, nil); response.Code != http.StatusUnprocessableEntity {
			t.Fatalf("bad list query accepted %s: %d", path, response.Code)
		}
	}
	for _, test := range []struct {
		id     string
		status int
	}{{"bad", 422}, {uuid.NewString(), 404}} {
		if response := fixture.request(t, http.MethodPost, "/api/v1/ssh-connections/"+test.id+"/evidence", fixture.admin, nil); response.Code != test.status {
			t.Fatalf("invalid evidence id: %d", response.Code)
		}
	}
}

func TestSSHLifecycleAPIUsesActiveSourceRulesBeforePagination(t *testing.T) {
	fixture := newControlFixture(t)
	ctx := context.Background()
	peer := "198.51.100.66"
	id := uuid.NewString()
	observation := controlLifecycleObservation(t, fixture, peer, id, "connected")
	if response := fixture.request(t, http.MethodPost, "/internal/v1/interact", fixture.node, observation); response.Code != http.StatusOK {
		t.Fatal(response.Body.String())
	}
	// Source preferences are shared across transports using authenticated evidence.
	identity, _, err := fixture.server.Registry.Authenticate(ctx, fixture.node)
	if err != nil {
		t.Fatal(err)
	}
	httpObservation := model.Observation{EventID: uuid.New(), SensorID: "edge-01-http", SessionKey: strings.Repeat("e", 64), PeerRef: strings.Repeat("f", 24), Transport: "http", Target: "root", Method: "GET", Signals: []model.Signal{}, Respond: true}
	httpObservation.Evidence, err = evidence.Capture(identity.EvidenceKey, peer, "http", "GET /", "GET /", httpObservation.EventID, httpObservation.SensorID, nil)
	if err != nil {
		t.Fatal(err)
	}
	response := fixture.request(t, http.MethodPost, "/internal/v1/interact", fixture.node, httpObservation)
	var reply model.Reply
	if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &reply) != nil {
		t.Fatal(response.Body.String())
	}
	source := privacy.Digest(fixture.config.PrivacyKey, "source-v1:"+peer, 32)
	if _, err := fixture.server.Store.ChangeSourceRule(ctx, reply.SessionID, source, store.SourceRuleChange{Reason: "known scanner", TTLSeconds: 60}); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		query string
		count int
	}{{"", 0}, {"?source_filter=all", 1}, {"?source_filter=only", 1}} {
		response := fixture.request(t, http.MethodGet, "/api/v1/ssh-connections"+test.query, fixture.admin, nil)
		var list struct {
			Items []store.SSHConnection `json:"items"`
		}
		if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &list) != nil || len(list.Items) != test.count {
			t.Fatalf("filter %s: %d %s", test.query, response.Code, response.Body.String())
		}
	}
	if _, err := fixture.server.Store.RevokeSourceRule(ctx, source, 1); err != nil {
		t.Fatal(err)
	}
	response = fixture.request(t, http.MethodGet, "/api/v1/ssh-connections", fixture.admin, nil)
	if !strings.Contains(response.Body.String(), id) {
		t.Fatal("revocation did not restore connection")
	}
	if _, err := fixture.server.Store.DB.Exec("UPDATE ssh_lifecycle SET created=?", model.Epoch(time.Now().Add(-8*24*time.Hour))); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.server.Store.Prune(ctx, 7); err != nil {
		t.Fatal(err)
	}
	if response := fixture.request(t, http.MethodPost, "/api/v1/ssh-connections/"+id+"/evidence", fixture.admin, nil); response.Code != http.StatusNotFound {
		t.Fatalf("pruned evidence retained: %d", response.Code)
	}
}

func TestSSHLifecycleEvidenceSummaryIncludesSessionAndRequiresAudit(t *testing.T) {
	fixture := newControlFixture(t)
	ctx := context.Background()
	peer, id := "198.51.100.67", uuid.NewString()
	connected := controlLifecycleObservation(t, fixture, peer, id, "connected")
	for _, stage := range []string{"closed", "connected", "authenticated"} {
		observation := connected
		if stage != "connected" {
			observation = controlLifecycleObservation(t, fixture, peer, id, stage)
		}
		if response := fixture.request(t, http.MethodPost, "/internal/v1/interact", fixture.node, observation); response.Code != http.StatusOK {
			t.Fatalf("ingest %s: %d %s", stage, response.Code, response.Body.String())
		}
	}
	identity, _, err := fixture.server.Registry.Authenticate(ctx, fixture.node)
	if err != nil {
		t.Fatal(err)
	}
	login := connected
	login.EventID, login.Target, login.Lifecycle, login.Respond = uuid.New(), "ssh_login", nil, true
	login.Evidence, err = evidence.Capture(identity.EvidenceKey, peer, "ssh", "SSH authentication", "synthetic test login", login.EventID, login.SensorID, nil)
	if err != nil {
		t.Fatal(err)
	}
	response := fixture.request(t, http.MethodPost, "/internal/v1/interact", fixture.node, login)
	var reply model.Reply
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &reply) != nil || reply.SessionID == "" {
		t.Fatalf("session ingress: %d %s", response.Code, response.Body.String())
	}
	source := privacy.Digest(fixture.config.PrivacyKey, "source-v1:"+peer, 32)
	if _, err := fixture.server.Store.ChangeSourceRule(ctx, reply.SessionID, source, store.SourceRuleChange{Reason: "known test source", TTLSeconds: 60}); err != nil {
		t.Fatal(err)
	}
	response = fixture.request(t, http.MethodGet, "/api/v1/ssh-connections?source_filter=only", fixture.admin, nil)
	var listed struct {
		Items []store.SSHConnection `json:"items"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &listed) != nil || len(listed.Items) != 1 {
		t.Fatalf("suppressed connection list: %d %s", response.Code, response.Body.String())
	}
	path := "/api/v1/ssh-connections/" + id + "/evidence"
	response = fixture.request(t, http.MethodPost, path, fixture.admin, nil)
	var details struct {
		Connection store.SSHConnection `json:"connection"`
		Items      []json.RawMessage   `json:"items"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &details) != nil || len(details.Items) != 3 ||
		!reflect.DeepEqual(details.Connection, listed.Items[0]) || details.Connection.SessionID == nil || *details.Connection.SessionID != reply.SessionID || !details.Connection.SourceSuppressed {
		t.Fatalf("evidence summary/session/rule contract: %d %s", response.Code, response.Body.String())
	}
	if _, err := fixture.server.Store.DB.Exec(`CREATE TRIGGER reject_ssh_evidence_audit BEFORE INSERT ON audit
 WHEN NEW.action='ssh_connection_evidence_accessed' BEGIN SELECT RAISE(ABORT,'synthetic audit unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	response = fixture.request(t, http.MethodPost, path, fixture.admin, nil)
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), "storage_unavailable") ||
		strings.Contains(response.Body.String(), peer) || strings.Contains(response.Body.String(), `"connection"`) || strings.Contains(response.Body.String(), `"items"`) {
		t.Fatalf("audit failure exposed unaudited connection or evidence: %d %s", response.Code, response.Body.String())
	}
	var audits int
	if err := fixture.server.Store.DB.QueryRow("SELECT COUNT(*) FROM audit WHERE action='ssh_connection_evidence_accessed'").Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("failed evidence read changed audit: count=%d err=%v", audits, err)
	}
}
