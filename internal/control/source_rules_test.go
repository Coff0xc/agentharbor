package control

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Coff0xc/agentharbor/internal/backup"
	"github.com/Coff0xc/agentharbor/internal/evidence"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/privacy"
	"github.com/Coff0xc/agentharbor/internal/store"

	"github.com/google/uuid"
)

func sourceRuleIngest(t *testing.T, fixture *controlFixture, transport, peer string) (string, string) {
	t.Helper()
	identity, ok, err := fixture.server.Registry.Authenticate(context.Background(), fixture.node)
	if err != nil || !ok {
		t.Fatalf("node identity: %v %v", ok, err)
	}
	observation := model.Observation{
		EventID: uuid.New(), SensorID: identity.ID + "-" + transport,
		SessionKey: strings.Repeat(strings.ReplaceAll(uuid.NewString(), "-", ""), 2),
		PeerRef:    privacy.Digest(fixture.config.PrivacyKey, peer, 24), Transport: transport,
		Target: "config", Method: "GET", Respond: true,
		Signals: []model.Signal{model.SignalSensitivePath, model.SignalSQLProbe, model.SignalShellProbe, model.SignalScanner, model.SignalAgentTrace, model.SignalInstructionOverride},
	}
	if transport == "ssh" {
		observation.Target, observation.Method = "cat_config", "SSH"
	}
	observation.Evidence, err = evidence.Capture(identity.EvidenceKey, peer, transport, "synthetic test request", "synthetic test request", observation.EventID, observation.SensorID, nil)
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
	return reply.SessionID, privacy.Digest(fixture.config.PrivacyKey, "source-v1:"+peer, 32)
}

func sourceRuleResponse(t *testing.T, response *httptest.ResponseRecorder) store.SourceRule {
	t.Helper()
	if response.Code != http.StatusOK {
		t.Fatalf("source rule request: %d %s", response.Code, response.Body.String())
	}
	var item store.SourceRule
	if err := json.Unmarshal(response.Body.Bytes(), &item); err != nil {
		t.Fatal(err)
	}
	return item
}

func TestSourceRulesAdminAuthorizationAndValidation(t *testing.T) {
	fixture := newControlFixture(t)
	session, source := sourceRuleIngest(t, fixture, "http", "203.0.113.41")
	path := "/api/v1/sessions/" + session + "/source-rules/" + source
	change := store.SourceRuleChange{Reason: "自有扫描器", TTLSeconds: 86400}
	for _, token := range []string{"", fixture.node} {
		for _, route := range []struct{ method, path string }{
			{http.MethodGet, "/api/v1/source-rules"},
			{http.MethodGet, "/api/v1/sessions/" + session + "/source-rules"},
			{http.MethodPut, path}, {http.MethodDelete, "/api/v1/source-rules/" + source + "?expected_version=1"},
		} {
			response := fixture.request(t, route.method, route.path, token, change)
			if response.Code != http.StatusUnauthorized {
				t.Fatalf("non-admin accepted for %s %s: %d", route.method, route.path, response.Code)
			}
		}
	}
	for _, path := range []string{
		"/api/v1/source-rules?status=unknown", "/api/v1/source-rules?limit=0", "/api/v1/source-rules?limit=201",
		"/api/v1/source-rules?offset=-1", "/api/v1/source-rules?offset=10001",
		"/api/v1/sessions/not-a-uuid/source-rules", "/api/v1/sessions?source_filter=unknown", "/api/v1/alerts?source_filter=unknown",
	} {
		response := fixture.request(t, http.MethodGet, path, fixture.admin, nil)
		if response.Code != http.StatusUnprocessableEntity {
			t.Fatalf("invalid query %s: %d %s", path, response.Code, response.Body.String())
		}
	}
	for _, body := range []any{
		map[string]any{"reason": "x", "ttl_seconds": 60, "extra": true},
		store.SourceRuleChange{Reason: "", TTLSeconds: 60},
		store.SourceRuleChange{Reason: "x", TTLSeconds: 31 * 86400},
	} {
		response := fixture.request(t, http.MethodPut, path, fixture.admin, body)
		if response.Code != http.StatusUnprocessableEntity {
			t.Fatalf("invalid rule: %d %s", response.Code, response.Body.String())
		}
	}
	for _, raw := range []string{"{", `{"reason":"x","ttl_seconds":60}{}`} {
		request := httptest.NewRequest(http.MethodPut, path, strings.NewReader(raw))
		request.Header.Set("Authorization", "Bearer "+fixture.admin)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		fixture.server.Handler.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest && response.Code != http.StatusUnprocessableEntity {
			t.Fatalf("malformed JSON accepted: %d %s", response.Code, response.Body.String())
		}
	}
	for _, suffix := range []string{"", "?expected_version=0", "?expected_version=-1", "?expected_version=abc"} {
		response := fixture.request(t, http.MethodDelete, "/api/v1/source-rules/"+source+suffix, fixture.admin, nil)
		if response.Code != http.StatusUnprocessableEntity {
			t.Fatalf("invalid revoke: %d %s", response.Code, response.Body.String())
		}
	}
	response := fixture.request(t, http.MethodPut, "/api/v1/sessions/"+session+"/source-rules/"+strings.Repeat("d", 32), fixture.admin, change)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "source_not_observed") {
		t.Fatalf("arbitrary source accepted: %d %s", response.Code, response.Body.String())
	}
	response = fixture.request(t, http.MethodPut, "/api/v1/sessions/"+uuid.NewString()+"/source-rules/"+source, fixture.admin, change)
	if response.Code != http.StatusNotFound {
		t.Fatalf("missing session: %d %s", response.Code, response.Body.String())
	}
	created := sourceRuleResponse(t, fixture.request(t, http.MethodPut, path, fixture.admin, change))
	if created.Version != 1 || created.Status != "active" {
		t.Fatalf("created: %+v", created)
	}
	response = fixture.request(t, http.MethodPut, path, fixture.admin, change)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "source_rule_version_conflict") {
		t.Fatalf("stale rule update: %d %s", response.Code, response.Body.String())
	}
	revoked := sourceRuleResponse(t, fixture.request(t, http.MethodDelete, "/api/v1/source-rules/"+source+"?expected_version=1", fixture.admin, nil))
	if revoked.Version != 2 || revoked.Status != "revoked" {
		t.Fatalf("revoked: %+v", revoked)
	}
}

func TestSourceRulesFilterListsWithoutChangingEvidenceOrAlerts(t *testing.T) {
	fixture := newControlFixture(t)
	ctx := context.Background()
	httpSession, source := sourceRuleIngest(t, fixture, "http", "203.0.113.41")
	sshSession, sshSource := sourceRuleIngest(t, fixture, "ssh", "203.0.113.41")
	otherSession, _ := sourceRuleIngest(t, fixture, "http", "203.0.113.42")
	if source != sshSource {
		t.Fatal("HTTP and SSH source references differ")
	}
	counts := func() map[string]int {
		t.Helper()
		result := map[string]int{}
		for _, table := range []string{"sessions", "events", "event_evidence", "alerts", "notification_events", "notification_deliveries"} {
			var count int
			if err := fixture.server.Store.DB.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&count); err != nil {
				t.Fatal(err)
			}
			result[table] = count
		}
		return result
	}
	before := counts()
	if before["alerts"] != 3 || before["notification_events"] != 3 {
		t.Fatalf("test ingress did not raise alerts: %v", before)
	}
	overviewBefore, err := fixture.server.Store.Overview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	created := sourceRuleResponse(t, fixture.request(t, http.MethodPut, "/api/v1/sessions/"+httpSession+"/source-rules/"+source,
		fixture.admin, store.SourceRuleChange{Reason: "known scanner", TTLSeconds: 86400}))
	for _, session := range []string{httpSession, sshSession} {
		response := fixture.request(t, http.MethodGet, "/api/v1/sessions/"+session+"/source-rules", fixture.admin, nil)
		var rules struct {
			Items []store.SourceRule `json:"items"`
		}
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &rules) != nil || len(rules.Items) != 1 || rules.Items[0] != created {
			t.Fatalf("correlated session rules: %d %s", response.Code, response.Body.String())
		}
	}
	for _, resource := range []string{"sessions", "alerts"} {
		for _, test := range []struct {
			query string
			count int
		}{{"", 3}, {"?source_filter=all", 3}, {"?source_filter=exclude", 1}, {"?source_filter=only", 2}} {
			response := fixture.request(t, http.MethodGet, "/api/v1/"+resource+test.query, fixture.admin, nil)
			var body struct {
				Items []map[string]any `json:"items"`
			}
			if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &body) != nil || len(body.Items) != test.count {
				t.Fatalf("%s %s: %d %s", resource, test.query, response.Code, response.Body.String())
			}
			for _, item := range body.Items {
				id := item["id"]
				if resource == "alerts" {
					id = item["session_id"]
				}
				if item["source_suppressed"] != (id != otherSession) {
					t.Fatalf("wrong source flag: %v", item)
				}
			}
		}
	}
	if after := counts(); !reflect.DeepEqual(before, after) {
		t.Fatalf("source rule changed retained data: before=%v after=%v", before, after)
	}
	overviewAfter, err := fixture.server.Store.Overview(ctx)
	delete(overviewBefore, "server_time")
	delete(overviewAfter, "server_time")
	if err != nil || !reflect.DeepEqual(overviewBefore, overviewAfter) {
		t.Fatalf("source rule changed overview: %v", err)
	}
	response := fixture.request(t, http.MethodPost, "/api/v1/sessions/"+httpSession+"/evidence", fixture.admin, nil)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "203.0.113.41") {
		t.Fatalf("suppressed evidence inaccessible: %d %s", response.Code, response.Body.String())
	}
	newSession, _ := sourceRuleIngest(t, fixture, "ssh", "203.0.113.41")
	if newSession == "" {
		t.Fatal("continued collection produced no session")
	}
	after := counts()
	if after["events"] != before["events"]+1 || after["alerts"] != before["alerts"]+1 || after["notification_events"] != before["notification_events"]+1 {
		t.Fatalf("source rule suppressed collection or alerts: before=%v after=%v", before, after)
	}
	if valid, err := fixture.server.Store.VerifyAudit(ctx); err != nil || !valid {
		t.Fatalf("source rule audit: %v %v", valid, err)
	}
}

func TestSourceRulesBackupRestorePreservesRulesAndEvidence(t *testing.T) {
	fixture := newControlFixture(t)
	ctx := context.Background()
	session, source := sourceRuleIngest(t, fixture, "http", "203.0.113.41")
	created := sourceRuleResponse(t, fixture.request(t, http.MethodPut, "/api/v1/sessions/"+session+"/source-rules/"+source,
		fixture.admin, store.SourceRuleChange{Reason: "known scanner", TTLSeconds: 86400}))
	backupPath := filepath.Join(t.TempDir(), "snapshot.db")
	if err := fixture.server.Store.Backup(ctx, backupPath); err != nil {
		t.Fatal(err)
	}
	restoredPath, err := backup.Restore(ctx, backupPath, filepath.Join(t.TempDir(), "restored"), fixture.config.AuditKey)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := store.Open(ctx, restoredPath, fixture.config.AuditKey)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	items, err := restored.ListSourceRules(ctx, "all", 50, 0)
	if err != nil || len(items) != 1 || items[0] != created {
		t.Fatalf("restored rule changed: %v %v", items, err)
	}
	rules, err := restored.SessionSourceRules(ctx, session)
	if err != nil || len(rules) != 1 || rules[0] != created {
		t.Fatalf("restored evidence binding changed: %v %v", rules, err)
	}
	sessions, err := restored.SessionsWithSourceFilter(ctx, "", 10, 0, "", "only")
	if err != nil || len(sessions) != 1 || sessions[0]["id"] != session {
		t.Fatalf("restored visibility changed: %v %v", sessions, err)
	}
	if valid, err := restored.VerifyAudit(ctx); err != nil || !valid {
		t.Fatalf("restored audit: %v %v", valid, err)
	}
}

func TestSourceRulesUnboundIngressRestoresSessionVisibility(t *testing.T) {
	fixture := newControlFixture(t)
	session, source := sourceRuleIngest(t, fixture, "http", "203.0.113.41")
	sourceRuleResponse(t, fixture.request(t, http.MethodPut, "/api/v1/sessions/"+session+"/source-rules/"+source,
		fixture.admin, store.SourceRuleChange{Reason: "known scanner", TTLSeconds: 86400}))
	checkState := func(suppressed bool, unknown int) {
		t.Helper()
		response := fixture.request(t, http.MethodGet, "/api/v1/sessions/"+session+"/source-rules", fixture.admin, nil)
		var state store.SourceRuleState
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &state) != nil || state.SourceSuppressed != suppressed || state.UnknownSourceEvents != unknown || len(state.Items) != 1 || state.Items[0].Status != "active" {
			t.Fatalf("source state: %d %s", response.Code, response.Body.String())
		}
	}
	checkState(true, 0)
	observation := model.Observation{EventID: uuid.New(), Transport: "http", Target: "root", Method: "GET", Signals: []model.Signal{}, Respond: true}
	if err := fixture.server.Store.DB.QueryRow("SELECT sensor_id,session_key,peer_ref FROM sessions WHERE id=?", session).
		Scan(&observation.SensorID, &observation.SessionKey, &observation.PeerRef); err != nil {
		t.Fatal(err)
	}
	response := fixture.request(t, http.MethodPost, "/internal/v1/interact", fixture.node, observation)
	if response.Code != http.StatusOK {
		t.Fatalf("legitimate evidence-free ingress: %d %s", response.Code, response.Body.String())
	}
	checkState(false, 1)
	for _, resource := range []string{"sessions", "alerts"} {
		response := fixture.request(t, http.MethodGet, "/api/v1/"+resource+"?source_filter=exclude", fixture.admin, nil)
		var body struct {
			Items []map[string]any `json:"items"`
		}
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &body) != nil || len(body.Items) != 1 || body.Items[0]["source_suppressed"] != false {
			t.Fatalf("unbound event hidden in %s: %d %s", resource, response.Code, response.Body.String())
		}
	}
}
