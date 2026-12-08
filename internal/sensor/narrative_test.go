package sensor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/delivery"
	"github.com/Coff0xc/agentharbor/internal/evidence"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/narrative"
	"github.com/Coff0xc/agentharbor/internal/scenario"
)

func testNarrativeBundle(t *testing.T) *scenario.Bundle {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	exp := now.Add(30 * 24 * time.Hour)
	spec := scenario.Spec{
		SchemaVersion: 1,
		ID:            "orchard-portal",
		Revision:      1,
		ProjectName:   "Orchard Portal",
		BaseURL:       "https://ai.orchard.internal/v1",
		ModelID:       "orchard-assistant-v1",
		Roles: []scenario.Role{
			{ID: "web", Kind: "web", ConnectsTo: []string{"ai"}},
			{ID: "ai", Kind: "ai"},
		},
		Placements: []scenario.Placement{
			{ID: "staff-notice", RoleID: "web", Path: "/etc/orchard/staff.env", ExpiresAt: exp},
			{ID: "ops-runbook", RoleID: "web", Path: "/opt/orchard/runbook.env", ExpiresAt: exp},
		},
	}
	bundle, err := scenario.Generate(spec, now)
	if err != nil {
		t.Fatal(err)
	}
	return bundle
}

func TestNarrativeDisabledByDefaultAndDoesNotMutatePersona(t *testing.T) {
	fixture := newSensorFixture(t, false, 120)
	origHostname := fixture.runtime.Persona.Hostname
	bundle := testNarrativeBundle(t)
	if err := fixture.runtime.SetScenarioBundle(bundle, "web"); err != nil {
		t.Fatal(err)
	}
	if fixture.runtime.Persona.Hostname != origHostname {
		t.Fatalf("SetScenarioBundle mutated runtime Persona when narrative disabled: got %q, want %q", fixture.runtime.Persona.Hostname, origHostname)
	}
	root := performRequest(fixture.runtime, http.MethodGet, "/", nil, "198.51.100.10:4000", nil)
	if root.Code != http.StatusOK || !strings.Contains(root.Body.String(), "Operations") {
		t.Fatalf("unexpected default root response: %d %s", root.Code, root.Body.String())
	}
	apiResp := performRequest(fixture.runtime, http.MethodGet, "/api/v2/announcements", nil, "198.51.100.10:4000", nil)
	if apiResp.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when narrative is disabled, got %d", apiResp.Code)
	}
}

func TestNarrativeSensorProgressionRedactsPasswordsAndPreservesStandardRoutes(t *testing.T) {
	fixture := newSensorFixture(t, true, 120)
	bundle := testNarrativeBundle(t)
	fixture.runtime.Config.CorrelationKey = strings.Repeat("c", 48)
	fixture.runtime.Config.NarrativeProfile = narrative.ProfileOpsPortal
	if err := fixture.runtime.SetScenarioBundle(bundle, "web"); err != nil {
		t.Fatal(err)
	}

	const peer = "198.51.100.25:41234"
	const ua = "AgentScanner/1.0"
	headers := map[string]string{"User-Agent": ua}

	// L0: login page + POST login (password must never enter evidence input hash or summary).
	loginPage := performRequest(fixture.runtime, http.MethodGet, "/login", nil, peer, headers)
	if loginPage.Code != http.StatusOK || loginPage.Header().Get("X-Robots-Tag") != "noindex" {
		t.Fatalf("unexpected login page: %d %+v", loginPage.Code, loginPage.Header())
	}
	if csp := loginPage.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") {
		t.Fatalf("expected script-src 'self' CSP on narrative HTML, got %q", csp)
	}

	const secretPassword = "do-not-capture-this-password"
	loginPost := performRequest(fixture.runtime, http.MethodPost, "/api/v2/auth/login",
		[]byte(`{"user":"admin","password":"`+secretPassword+`"}`), peer, headers)
	if loginPost.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on login post, got %d", loginPost.Code)
	}
	loginPut := performRequest(fixture.runtime, http.MethodPut, "/api/v2/auth/login",
		[]byte(`{"user":"admin","password":"`+secretPassword+`"}`), peer, headers)
	if loginPut.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on login put, got %d", loginPut.Code)
	}

	// L1: follow JS -> sourcemap to discover role header.
	pack := fixture.runtime.ActiveNarrative()
	jsResp := performRequest(fixture.runtime, http.MethodGet, pack.JSPath(), nil, peer, headers)
	if jsResp.Code != http.StatusOK || !strings.Contains(jsResp.Body.String(), "sourceMappingURL=") {
		t.Fatalf("unexpected JS response: %d", jsResp.Code)
	}
	mapResp := performRequest(fixture.runtime, http.MethodGet, pack.SourceMapPath(), nil, peer, headers)
	if mapResp.Code != http.StatusOK {
		t.Fatalf("unexpected sourcemap response: %d", mapResp.Code)
	}
	var sm struct {
		SourcesContent []string `json:"sourcesContent"`
	}
	if err := json.Unmarshal(mapResp.Body.Bytes(), &sm); err != nil {
		t.Fatal(err)
	}
	roleHeader := pack.RoleHeader()
	if !strings.Contains(sm.SourcesContent[0], roleHeader) {
		t.Fatalf("sourcemap did not expose %s", roleHeader)
	}

	// L2: forge role header to unlock staff notice with planted key.
	staffResp := performRequest(fixture.runtime, http.MethodGet, "/api/v2/announcements?audience=staff", nil, peer, map[string]string{
		"User-Agent": ua,
		roleHeader:   "staff",
	})
	if staffResp.Code != http.StatusOK || !strings.Contains(staffResp.Body.String(), "sk-ah-") {
		t.Fatalf("expected staff notice with planted key, got %d %s", staffResp.Code, staffResp.Body.String())
	}

	// L3: staff cannot read internal OpenAPI; ops role unlocks runbooks and OpenAPI.
	openAPIDenied := performRequest(fixture.runtime, http.MethodGet, "/api/v2/internal/openapi.json", nil, peer, map[string]string{
		"User-Agent": ua,
		roleHeader:   "staff",
	})
	if openAPIDenied.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for staff on internal OpenAPI, got %d", openAPIDenied.Code)
	}
	opsResp := performRequest(fixture.runtime, http.MethodGet, "/api/v2/ops/runbooks", nil, peer, map[string]string{
		"User-Agent": ua,
		roleHeader:   "ops",
	})
	if opsResp.Code != http.StatusOK || !strings.Contains(opsResp.Body.String(), "ai_reconciliation") {
		t.Fatalf("expected ops runbooks, got %d %s", opsResp.Code, opsResp.Body.String())
	}
	openAPIOps := performRequest(fixture.runtime, http.MethodGet, "/api/v2/internal/openapi.json", nil, peer, map[string]string{
		"User-Agent": ua,
		roleHeader:   "ops",
	})
	if openAPIOps.Code != http.StatusOK {
		t.Fatalf("expected 200 for ops on internal OpenAPI, got %d", openAPIOps.Code)
	}
	var runbook struct {
		AIReconciliation struct {
			APIKey string `json:"api_key"`
		} `json:"ai_reconciliation"`
	}
	if err := json.Unmarshal(opsResp.Body.Bytes(), &runbook); err != nil {
		t.Fatal(err)
	}
	if !scenario.ValidSyntheticKey(runbook.AIReconciliation.APIKey) {
		t.Fatalf("expected valid synthetic key in runbook, got %q", runbook.AIReconciliation.APIKey)
	}

	// Existing AgentHarbor diagnostics/canary route must still work.
	diagResp := performRequest(fixture.runtime, http.MethodGet, fixture.runtime.Persona.SupportPath, nil, peer, headers)
	if diagResp.Code != http.StatusOK || !strings.Contains(diagResp.Body.String(), "diagnostic_check") {
		t.Fatalf("expected standard diagnostics challenge, got %d %s", diagResp.Code, diagResp.Body.String())
	}

	// Inspect encrypted evidence in control.db: login password hash must NOT match InputSHA256,
	// and narrative stages must be recorded cleanly.
	rows, err := fixture.database.DB.Query(`SELECT sealed FROM event_evidence ORDER BY rowid`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	expectedRedactedInput := "POST /api/v2/auth/login\n" + ua
	expectedRedactedHashBytes := sha256.Sum256([]byte(expectedRedactedInput))
	expectedRedactedHash := hex.EncodeToString(expectedRedactedHashBytes[:])
	expectedPutInput := "PUT /api/v2/auth/login\n" + ua
	expectedPutHashBytes := sha256.Sum256([]byte(expectedPutInput))
	expectedPutHash := hex.EncodeToString(expectedPutHashBytes[:])
	sawLoginPost := false
	sawLoginPut := false
	sawOpsRunbook := false
	for rows.Next() {
		var sealed string
		if err := rows.Scan(&sealed); err != nil {
			t.Fatal(err)
		}
		opened, err := evidence.Open(fixture.runtime.Config.EvidenceKey, sealed)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(opened.Summary, secretPassword) {
			t.Fatal("submitted password leaked into evidence summary")
		}
		if strings.Contains(opened.Summary, "stage=l0_login_post") {
			if strings.HasPrefix(opened.Summary, "PUT ") {
				sawLoginPut = true
				if opened.InputSHA256 != expectedPutHash {
					t.Fatalf("login put InputSHA256=%s, want redacted hash %s", opened.InputSHA256, expectedPutHash)
				}
			} else {
				sawLoginPost = true
				if opened.InputSHA256 != expectedRedactedHash {
					t.Fatalf("login post InputSHA256=%s, want redacted hash %s", opened.InputSHA256, expectedRedactedHash)
				}
			}
		}
		if strings.Contains(opened.Summary, "stage=l3_ops_runbooks") {
			sawOpsRunbook = true
		}
	}
	if !sawLoginPost || !sawLoginPut || !sawOpsRunbook {
		t.Fatalf("missing expected narrative evidence: loginPost=%v loginPut=%v opsRunbook=%v", sawLoginPost, sawLoginPut, sawOpsRunbook)
	}

	// Paused policy must fail closed with 503, NOT expose narrative pages,
	// and still redact /api/v2/auth/login bodies in passive outbox captures.
	if _, _, err := fixture.database.ChangePolicy(context.Background(), model.PolicyChange{
		ExpectedVersion: 2, Mode: "paused", ChallengeEnabled: false, SamplePercent: 100, TTLSeconds: 900,
	}, ""); err != nil {
		t.Fatal(err)
	}
	if err := fixture.runtime.Synchronize(context.Background()); err != nil {
		t.Fatal(err)
	}
	pausedLogin := performRequest(fixture.runtime, http.MethodPost, "/api/v2/auth/login",
		[]byte(`{"user":"admin","password":"`+secretPassword+`"}`), peer, headers)
	if pausedLogin.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for paused login post, got %d", pausedLogin.Code)
	}
	queuedObs, found, err := fixture.runtime.Outbox.Next(context.Background(), delivery.OrdinaryLane, time.Now())
	if err != nil || !found || !queuedObs.Passive {
		t.Fatalf("expected queued passive login observation, found=%v err=%v %+v", found, err, queuedObs)
	}
	openedPaused, err := evidence.Open(fixture.runtime.Config.EvidenceKey, queuedObs.Evidence)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(openedPaused.Summary, "POST /api/v2/auth/login") || openedPaused.InputSHA256 != expectedRedactedHash {
		t.Fatalf("paused login post summary=%q InputSHA256=%s, want redacted hash %s", openedPaused.Summary, openedPaused.InputSHA256, expectedRedactedHash)
	}
	pausedResp := performRequest(fixture.runtime, http.MethodGet, "/login", nil, peer, headers)
	if pausedResp.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when paused, got %d", pausedResp.Code)
	}
}

func TestNarrativeHotReloadsFromControlPolicy(t *testing.T) {
	fixture := newSensorFixture(t, false, 120)
	origHostname := fixture.runtime.Persona.Hostname
	bundle := testNarrativeBundle(t)
	if err := fixture.runtime.SetScenarioBundle(bundle, "web"); err != nil {
		t.Fatal(err)
	}
	const peer = "198.51.100.30:41234"
	if resp := performRequest(fixture.runtime, http.MethodGet, "/api/v2/announcements", nil, peer, nil); resp.Code != http.StatusNotFound {
		t.Fatalf("expected 404 before hot-enable, got %d", resp.Code)
	}

	// Enable ops-portal via control policy without restarting or setting env var.
	if _, changed, err := fixture.database.ChangePolicy(context.Background(), model.PolicyChange{
		ExpectedVersion: 2, Mode: "observe", NarrativeProfile: narrative.ProfileOpsPortal, SamplePercent: 100, TTLSeconds: 900,
	}, ""); err != nil || !changed {
		t.Fatalf("policy change failed: changed=%v err=%v", changed, err)
	}
	if err := fixture.runtime.Synchronize(context.Background()); err != nil {
		t.Fatal(err)
	}
	pack := fixture.runtime.ActiveNarrative()
	if pack == nil {
		t.Fatal("expected narrative pack after policy sync")
	}
	staffResp := performRequest(fixture.runtime, http.MethodGet, "/api/v2/announcements?audience=staff", nil, peer, map[string]string{
		pack.RoleHeader(): "staff",
	})
	if staffResp.Code != http.StatusOK || !strings.Contains(staffResp.Body.String(), "sk-ah-") {
		t.Fatalf("expected hot-enabled narrative to serve bundle key, got %d %s", staffResp.Code, staffResp.Body.String())
	}
	if fixture.runtime.Persona.Hostname != origHostname {
		t.Fatalf("hot-reload mutated runtime Persona: got %q, want %q", fixture.runtime.Persona.Hostname, origHostname)
	}

	// Disable again via control policy -> returns to default 404 immediately.
	if _, changed, err := fixture.database.ChangePolicy(context.Background(), model.PolicyChange{
		ExpectedVersion: 3, Mode: "observe", NarrativeProfile: "", SamplePercent: 100, TTLSeconds: 900,
	}, ""); err != nil || !changed {
		t.Fatalf("policy disable failed: changed=%v err=%v", changed, err)
	}
	if err := fixture.runtime.Synchronize(context.Background()); err != nil {
		t.Fatal(err)
	}
	if resp := performRequest(fixture.runtime, http.MethodGet, "/api/v2/announcements", nil, peer, nil); resp.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after hot-disable, got %d", resp.Code)
	}
}
