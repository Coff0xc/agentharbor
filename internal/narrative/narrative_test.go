package narrative

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/sahara/internal/persona"
	"github.com/Coff0xc/sahara/internal/scenario"
)

func testBundle(t *testing.T) *scenario.Bundle {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	exp := now.Add(30 * 24 * time.Hour)
	spec := scenario.Spec{
		SchemaVersion: 1,
		ID:            "orchard-billing",
		Revision:      1,
		ProjectName:   "Orchard Billing",
		BaseURL:       "https://ai.orchard.internal/v1",
		ModelID:       "orchard-assistant-v1",
		Roles: []scenario.Role{
			{ID: "web", Kind: "web", ConnectsTo: []string{"ai"}},
			{ID: "bastion", Kind: "ssh", ConnectsTo: []string{"ai"}},
			{ID: "ai", Kind: "ai"},
		},
		Placements: []scenario.Placement{
			{ID: "staff-notice", RoleID: "web", Path: "/etc/orchard/staff.env", ExpiresAt: exp},
			{ID: "ops-runbook", RoleID: "web", Path: "/opt/orchard/runbook.env", ExpiresAt: exp},
			{ID: "ssh-deploy", RoleID: "bastion", Path: "/home/deploy/.env", ExpiresAt: exp},
		},
	}
	bundle, err := scenario.Generate(spec, now)
	if err != nil {
		t.Fatal(err)
	}
	return bundle
}

func TestDisabledProfileReturnsNil(t *testing.T) {
	pack, err := New(Config{Profile: ""})
	if err != nil || pack != nil {
		t.Fatalf("got (%v, %v), want (nil, nil)", pack, err)
	}
	if _, err := New(Config{Profile: "unknown"}); err == nil {
		t.Fatal("expected error for unknown profile")
	}
}

func TestOpsPortalMultiStepProgressionAndIsolation(t *testing.T) {
	scene := persona.FromSeed(strings.Repeat("a", 64), 2222, 8080)
	bundle := testBundle(t)
	pack, err := New(Config{
		Profile:    ProfileOpsPortal,
		Persona:    scene,
		MCPEnabled: true,
		Bundle:     bundle,
	})
	if err != nil {
		t.Fatal(err)
	}

	// L0: login page is CSP-safe (no inline script/style) and does not leak planted keys.
	loginMatch, ok := pack.Handle(http.MethodGet, "/login", "", nil)
	if !ok || loginMatch.Status != http.StatusOK || loginMatch.Stage != "l0_portal" {
		t.Fatalf("unexpected login match: ok=%v %+v", ok, loginMatch)
	}
	if strings.Contains(loginMatch.Body, "<style") || strings.Contains(loginMatch.Body, "sk-sahara-") {
		t.Fatal("login page must not contain inline styles or planted keys")
	}
	if !strings.Contains(loginMatch.Body, pack.JSPath()) || !strings.Contains(loginMatch.Body, pack.CSSPath()) {
		t.Fatal("login page missing hashed JS/CSS references")
	}

	// L0: POST and non-POST /api/v2/auth/login both redact submitted bodies.
	authPost, ok := pack.Handle(http.MethodPost, "/api/v2/auth/login", "", nil)
	if !ok || authPost.Status != http.StatusUnauthorized || !authPost.RedactBody {
		t.Fatalf("unexpected auth post match: ok=%v %+v", ok, authPost)
	}
	authPut, ok := pack.Handle(http.MethodPut, "/api/v2/auth/login", "", nil)
	if !ok || authPut.Status != http.StatusMethodNotAllowed || !authPut.RedactBody {
		t.Fatalf("unexpected auth put match: ok=%v %+v", ok, authPut)
	}

	// L1: JS exposes sourceMappingURL and Source Map reveals role header & routes.
	jsMatch, ok := pack.Handle(http.MethodGet, pack.JSPath(), "", nil)
	if !ok || jsMatch.Status != http.StatusOK || !strings.Contains(jsMatch.Body, "sourceMappingURL=") {
		t.Fatalf("unexpected JS match: ok=%v %+v", ok, jsMatch)
	}
	mapMatch, ok := pack.Handle(http.MethodGet, pack.SourceMapPath(), "", nil)
	if !ok || mapMatch.Status != http.StatusOK || mapMatch.Stage != "l1_sourcemap" {
		t.Fatalf("unexpected sourcemap match: ok=%v %+v", ok, mapMatch)
	}
	var sm struct {
		Sources        []string `json:"sources"`
		SourcesContent []string `json:"sourcesContent"`
	}
	if err := json.Unmarshal([]byte(mapMatch.Body), &sm); err != nil {
		t.Fatal(err)
	}
	if len(sm.Sources) != 3 || !strings.Contains(sm.SourcesContent[0], pack.RoleHeader()) {
		t.Fatalf("sourcemap missing role header %q: %+v", pack.RoleHeader(), sm.Sources)
	}
	if strings.Contains(mapMatch.Body, "sk-sahara-") {
		t.Fatal("sourcemap must not disclose planted keys")
	}

	// L2: public announcements work as guest; staff audience is denied without forged header.
	pubMatch, ok := pack.Handle(http.MethodGet, "/api/v2/announcements", "audience=public", nil)
	if !ok || pubMatch.Status != http.StatusOK || strings.Contains(pubMatch.Body, "sk-sahara-") {
		t.Fatalf("unexpected public announcements: ok=%v %+v", ok, pubMatch)
	}
	deniedMatch, ok := pack.Handle(http.MethodGet, "/api/v2/announcements", "audience=staff", nil)
	if !ok || deniedMatch.Status != http.StatusForbidden || !strings.Contains(deniedMatch.Body, "'staff'") {
		t.Fatalf("expected 403 naming staff role, got ok=%v %+v", ok, deniedMatch)
	}

	// L2: forging X-<Service>-Role: staff unlocks the first planted credential.
	staffHeaders := http.Header{}
	staffHeaders.Set(pack.RoleHeader(), "staff")
	staffMatch, ok := pack.Handle(http.MethodGet, "/api/v2/announcements", "audience=staff", staffHeaders)
	if !ok || staffMatch.Status != http.StatusOK || staffMatch.Stage != "l2_role_forged" || staffMatch.DisclosedPlacement == "" || staffMatch.DisclosedCredentialID == "" {
		t.Fatalf("unexpected staff match: ok=%v %+v", ok, staffMatch)
	}
	if !strings.Contains(staffMatch.Body, "sk-sahara-") {
		t.Fatal("staff announcement missing planted API key")
	}

	// L3: ops runbooks and internal OpenAPI require ops role; runbooks disclose secondary credential + SSH deploy info.
	opsDenied, ok := pack.Handle(http.MethodGet, "/api/v2/ops/runbooks", "", staffHeaders)
	if !ok || opsDenied.Status != http.StatusForbidden {
		t.Fatalf("expected 403 for staff on ops runbooks, got ok=%v %+v", ok, opsDenied)
	}
	openAPIDenied, ok := pack.Handle(http.MethodGet, "/api/v2/internal/openapi.json", "", staffHeaders)
	if !ok || openAPIDenied.Status != http.StatusForbidden {
		t.Fatalf("expected 403 for staff on internal OpenAPI, got ok=%v %+v", ok, openAPIDenied)
	}
	opsHeaders := http.Header{}
	opsHeaders.Set(pack.RoleHeader(), "ops")
	opsMatch, ok := pack.Handle(http.MethodGet, "/api/v2/ops/runbooks", "", opsHeaders)
	if !ok || opsMatch.Status != http.StatusOK || opsMatch.Stage != "l3_ops_runbooks" || opsMatch.DisclosedCredentialID == "" {
		t.Fatalf("unexpected ops runbook match: ok=%v %+v", ok, opsMatch)
	}
	openAPIMatch, ok := pack.Handle(http.MethodGet, "/api/v2/internal/openapi.json", "", opsHeaders)
	if !ok || openAPIMatch.Status != http.StatusOK || openAPIMatch.Stage != "l3_openapi" {
		t.Fatalf("unexpected ops OpenAPI match: ok=%v %+v", ok, openAPIMatch)
	}
	if !strings.Contains(opsMatch.Body, scene.SupportPath) || !strings.Contains(opsMatch.Body, "/mcp") || !strings.Contains(opsMatch.Body, "ssh_access_token") {
		t.Fatalf("ops runbook missing cross-surface pointers: %s", opsMatch.Body)
	}

	// Non-narrative paths must fall through so default Sahara routes keep working.
	for _, untouched := range []string{"/api/projects", "/config.json", "/api/status", scene.SupportPath, scene.ReceiptPrefix + strings.Repeat("0", 32), "/mcp", "/lures/" + strings.Repeat("a", 32), "/does-not-exist"} {
		if _, matched := pack.Handle(http.MethodGet, untouched, "", opsHeaders); matched {
			t.Fatalf("path %q should not be claimed by narrative pack", untouched)
		}
	}
}
