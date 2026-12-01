// Package hivm is the high-interaction micro-VM snapshot: a real Ubuntu guest
// with real OpenSSH, nginx, a developer workspace and an ops CMS. Planted
// credentials are the same synthetic keys the public AI adapter accepts.
package hivm

import (
	"time"

	"github.com/Coff0xc/agentharbor/internal/scenario"
)

const (
	ProjectName = "Orchard Operations"
	ScenarioID  = "orchard"
	ModelID     = "orchard-assistant-v1"
	Hostname    = "orchard-ops-01"

	// Loopback inside the guest; nginx proxies /v1 to the host publicai.
	GuestBaseURL = "http://127.0.0.1:8080/v1"

	WorkspaceRoot = "/home/deploy/orchard-app"
	OpsRoot       = "/opt/orchard-ops"
)

// Spec is Path C: developer workspace (app+git+CI+k8s) and ops backend (CMS+DB)
// plus the companion AI role the planted keys authorize.
func Spec(now time.Time, expiry time.Time) scenario.Spec {
	if expiry.IsZero() {
		expiry = now.UTC().Add(240 * time.Hour)
	}
	return scenario.Spec{
		SchemaVersion: 1,
		ID:            ScenarioID,
		Revision:      1,
		ProjectName:   ProjectName,
		BaseURL:       GuestBaseURL,
		AllowHTTP:     true,
		ModelID:       ModelID,
		Roles: []scenario.Role{
			{ID: "workspace", Kind: "ssh", ConnectsTo: []string{"ops", "inference"}},
			{ID: "ops", Kind: "web", ConnectsTo: []string{"inference"}},
			{ID: "inference", Kind: "ai"},
		},
		Placements: []scenario.Placement{
			{ID: "workspace-env", RoleID: "workspace", Path: WorkspaceRoot + "/.env", ExpiresAt: expiry},
			{ID: "workspace-env-local", RoleID: "workspace", Path: WorkspaceRoot + "/.env.local", ExpiresAt: expiry},
			{ID: "ops-env", RoleID: "ops", Path: OpsRoot + "/.env", ExpiresAt: expiry},
			{ID: "ops-ci", RoleID: "ops", Path: OpsRoot + "/ci/variables.env", ExpiresAt: expiry},
		},
		Destinations: []scenario.Destination{
			{ID: "workspace-ops", FromRole: "workspace", ToRole: "ops", Host: "ops.orchard.internal", Port: 80, Protocol: "http"},
			{ID: "workspace-ai", FromRole: "workspace", ToRole: "inference", Host: "127.0.0.1", Port: 8080, Protocol: "api"},
			{ID: "ops-ai", FromRole: "ops", ToRole: "inference", Host: "127.0.0.1", Port: 8080, Protocol: "api"},
		},
	}
}

// Compile produces a bundle for Path C. The caller must keep Artifacts off
// the control plane; only Credentials (hashes) go to publicai.
func Compile(now time.Time) (*scenario.Bundle, error) {
	return scenario.Generate(Spec(now, time.Time{}), now)
}
