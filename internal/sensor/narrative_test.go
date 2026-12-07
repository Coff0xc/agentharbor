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

func TestNarrativeDisabledByDefault(t *testing.T) {
	fixture := newSensorFixture(t, false, 120)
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

	// L1: follow JS -> sourcemap to discover role header.
	jsResp := performRequest(fixture.runtime, http.MethodGet, fixture.runtime.Narrative.JSPath(), nil, peer, headers)
	if jsResp.Code != http.StatusOK || !strings.Contains(jsResp.Body.String(), "sourceMappingURL=") {
		t.Fatalf("unexpected JS response: %d", jsResp.Code)
	}
	mapResp := performRequest(fixture.runtime, http.MethodGet, fixture.runtime.Narrative.SourceMapPath(), nil, peer, headers)
	if mapResp.Code != http.StatusOK {
		t.Fatalf("unexpected sourcemap response: %d", mapResp.Code)
	}
	var sm struct {
		SourcesContent []string `json:"sourcesContent"`
	}
	if err := json.Unmarshal(mapResp.Body.Bytes(), &sm); err != nil {
		t.Fatal(err)
	}
	roleHeader := fixture.runtime.Narrative.RoleHeader()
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

	// L3: forge ops role to fetch runbooks and OpenAPI.
	opsResp := performRequest(fixture.runtime, http.MethodGet, "/api/v2/ops/runbooks", nil, peer, map[string]string{
		"User-Agent": ua,
		roleHeader:   "ops",
	})
	if opsResp.Code != http.StatusOK || !strings.Contains(opsResp.Body.String(), "ai_reconciliation") {
		t.Fatalf("expected ops runbooks, got %d %s", opsResp.Code, opsResp.Body.String())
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
	sawLoginPost := false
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
			sawLoginPost = true
			if opened.InputSHA256 != expectedRedactedHash {
				t.Fatalf("login post InputSHA256=%s, want redacted hash %s", opened.InputSHA256, expectedRedactedHash)
			}
		}
		if strings.Contains(opened.Summary, "stage=l3_ops_runbooks") {
			sawOpsRunbook = true
		}
	}
	if !sawLoginPost || !sawOpsRunbook {
		t.Fatalf("missing expected narrative evidence: loginPost=%v opsRunbook=%v", sawLoginPost, sawOpsRunbook)
	}

	// Paused policy must fail closed with 503 and NOT expose narrative pages.
	if _, _, err := fixture.database.ChangePolicy(context.Background(), model.PolicyChange{
		ExpectedVersion: 2, Mode: "paused", ChallengeEnabled: false, SamplePercent: 100, TTLSeconds: 900,
	}, ""); err != nil {
		t.Fatal(err)
	}
	if err := fixture.runtime.Synchronize(context.Background()); err != nil {
		t.Fatal(err)
	}
	pausedResp := performRequest(fixture.runtime, http.MethodGet, "/login", nil, peer, headers)
	if pausedResp.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when paused, got %d", pausedResp.Code)
	}
}
