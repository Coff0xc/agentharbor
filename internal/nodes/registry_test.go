package nodes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/evidence"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/store"

	"github.com/google/uuid"
)

func newRegistry(t *testing.T, limit int) (*Registry, *store.Store, string) {
	t.Helper()
	auditKey := strings.Repeat("a", 48)
	database, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "control.db"), auditKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	registry, err := New(database, limit)
	if err != nil {
		t.Fatal(err)
	}
	return registry, database, auditKey
}

func createNode(t *testing.T, registry *Registry, id string) map[string]any {
	t.Helper()
	result, err := registry.Create(context.Background(), CreateInput{ID: id, Label: id, ControlURL: "https://hub.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func deploymentValue(t *testing.T, raw, key string) string {
	t.Helper()
	prefix := key + "="
	for _, line := range strings.Split(raw, "\n") {
		if strings.HasPrefix(line, prefix) {
			return strings.TrimPrefix(line, prefix)
		}
	}
	t.Fatalf("%s missing from deployment configuration", key)
	return ""
}

func TestIdentityOwnsLureTransportsOnHTTPSensor(t *testing.T) {
	identity := Identity{ID: "edge-01"}
	if !identity.Owns("edge-01-http", "http") || !identity.Owns("edge-01-ssh", "ssh") || !identity.Owns("edge-01-agent", "agent") {
		t.Fatal("core transports were rejected")
	}
	for _, transport := range []string{"redis", "ftp", "mysql", "smtp"} {
		if !identity.Owns("edge-01-http", transport) {
			t.Fatalf("http sensor does not own lure transport %s", transport)
		}
		if identity.Owns("edge-01-ssh", transport) || identity.Owns("edge-01-agent", transport) {
			t.Fatalf("unrelated sensor owned lure transport %s", transport)
		}
	}
}

func TestCredentialsAreHashedRotatedAndRevoked(t *testing.T) {
	registry, database, _ := newRegistry(t, 20)
	result := createNode(t, registry, "edge-01")
	deployment := result["deployment_env"].(string)
	token := deploymentValue(t, deployment, "TRAP_SENSOR_TOKEN")
	evidenceKey := deploymentValue(t, deployment, "TRAP_EVIDENCE_KEY")

	identity, ok, err := registry.Authenticate(context.Background(), token)
	if err != nil || !ok || identity.ID != "edge-01" || identity.EvidenceKey != evidenceKey {
		t.Fatalf("initial authentication failed: identity=%+v ok=%v err=%v", identity, ok, err)
	}
	var storedToken, storedEvidence string
	if err := database.DB.QueryRow("SELECT token_hash,evidence_key FROM nodes WHERE id='edge-01'").Scan(&storedToken, &storedEvidence); err != nil {
		t.Fatal(err)
	}
	if storedToken == token || storedEvidence == evidenceKey || strings.Contains(storedEvidence, evidenceKey) {
		t.Fatal("node credentials were stored in plaintext")
	}

	rotated, err := registry.Credential(context.Background(), "edge-01", 1, true)
	if err != nil {
		t.Fatal(err)
	}
	newToken := rotated["sensor_token"].(string)
	if newToken == token {
		t.Fatal("credential rotation reused the previous token")
	}
	if _, ok, _ := registry.Authenticate(context.Background(), token); ok {
		t.Fatal("old token remained valid after rotation")
	}
	if _, ok, _ := registry.Authenticate(context.Background(), newToken); !ok {
		t.Fatal("new token did not authenticate")
	}
	if _, err := registry.Credential(context.Background(), "edge-01", 1, true); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale credential version returned %v", err)
	}

	if _, err := registry.Credential(context.Background(), "edge-01", 2, false); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := registry.Authenticate(context.Background(), newToken); ok {
		t.Fatal("revoked token remained valid")
	}
	if _, err := registry.Credential(context.Background(), "edge-01", 3, true); err != nil {
		t.Fatal(err)
	}
}

func TestEvidenceKeyRebindForLegacyNodeIsAtomic(t *testing.T) {
	registry, database, _ := newRegistry(t, 20)
	result := createNode(t, registry, "old-node")
	deployment := result["deployment_env"].(string)
	token := deploymentValue(t, deployment, "TRAP_SENSOR_TOKEN")
	oldKey := deploymentValue(t, deployment, "TRAP_EVIDENCE_KEY")

	// Reproduce a schema-v2 node created by a pre-evidence-key release.
	if _, err := database.DB.Exec("UPDATE nodes SET evidence_key='' WHERE id='old-node'"); err != nil {
		t.Fatal(err)
	}
	eventID := uuid.New()
	oldSealed, err := evidence.Capture(oldKey, "203.0.113.8", "http", "GET /.env", "secret=before-rotation", eventID, "old-node-http", nil)
	if err != nil {
		t.Fatal(err)
	}

	rotated, err := registry.RotateEvidenceKey(context.Background(), "old-node", 1)
	if err != nil {
		t.Fatal(err)
	}
	newKey := rotated["evidence_key"].(string)
	if newKey == oldKey || rotated["node_env_fragment"] != "TRAP_EVIDENCE_KEY="+newKey+"\n" || rotated["version"] != 2 {
		t.Fatalf("unexpected rotation response: %#v", rotated)
	}
	if _, ok := rotated["sensor_token"]; ok {
		t.Fatal("evidence rotation exposed the sensor token")
	}
	if _, err := evidence.Open(newKey, oldSealed); err == nil {
		t.Fatal("old evidence decrypted after key rotation")
	}
	newSealed, err := evidence.Capture(newKey, "203.0.113.8", "http", "GET /status", "after-rotation", uuid.New(), "old-node-http", nil)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := evidence.Open(newKey, newSealed)
	if err != nil || opened.SensorID != "old-node-http" {
		t.Fatalf("new evidence did not verify: %+v %v", opened, err)
	}

	identity, ok, err := registry.Authenticate(context.Background(), token)
	if err != nil || !ok || identity.EvidenceKey != newKey {
		t.Fatalf("node did not receive the rebound key: %+v %v %v", identity, ok, err)
	}
	items, err := registry.List(context.Background())
	if err != nil || len(items) != 1 || items[0]["evidence_key_ready"] != true || items[0]["version"] != 2 {
		t.Fatalf("node list did not expose readiness: %#v %v", items, err)
	}
	if _, err := registry.RotateEvidenceKey(context.Background(), "old-node", 1); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale evidence-key rotation returned %v", err)
	}
	if _, err := registry.Credential(context.Background(), "old-node", 2, false); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.RotateEvidenceKey(context.Background(), "old-node", 3); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked node changed evidence key: %v", err)
	}

	var stored string
	if err := database.DB.QueryRow("SELECT evidence_key FROM nodes WHERE id='old-node'").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored == "" || stored == newKey || strings.Contains(stored, newKey) {
		t.Fatal("rebound evidence key was not wrapped at rest")
	}
	entries, err := database.AuditEntries(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, entry := range entries {
		if fmt.Sprint(entry["action"]) == "node_evidence_key_rotated" {
			found = true
			if strings.Contains(fmt.Sprint(entry), newKey) {
				t.Fatal("audit entry contains the evidence key")
			}
		}
	}
	if !found {
		t.Fatal("evidence-key rotation was not audited")
	}
	if valid, err := database.VerifyAudit(context.Background()); err != nil || !valid {
		t.Fatalf("audit chain invalid: %v", err)
	}
}

func TestNodeCapacityAndConnectionURLValidation(t *testing.T) {
	validationRegistry, _, _ := newRegistry(t, 20)
	for _, endpoint := range []string{
		"http://hub.example.test", "https://user:pass@hub.example.test", "https://hub.example.test/path",
		"https://hub.example.test?token=1", "https://hub.example.test/#fragment", "file:///tmp/socket",
	} {
		if _, err := validationRegistry.Create(context.Background(), CreateInput{ID: "bad-url", Label: "bad", ControlURL: endpoint}); err == nil {
			t.Errorf("control URL %q was accepted", endpoint)
		}
	}
	created, err := validationRegistry.Create(context.Background(), CreateInput{ID: "local", Label: "local", ControlURL: "http://127.0.0.1:9000/"})
	if err != nil || !strings.Contains(created["deployment_env"].(string), "TRAP_CONTROL_URL=http://127.0.0.1:9000") {
		t.Fatalf("loopback development URL failed: %v", err)
	}

	capacityRegistry, _, _ := newRegistry(t, 20)
	for index := 0; index < 20; index++ {
		createNode(t, capacityRegistry, fmt.Sprintf("node-%02d", index))
	}
	if _, err := capacityRegistry.Create(context.Background(), CreateInput{ID: "node-over", Label: "over", ControlURL: "https://hub.example.test"}); !errors.Is(err, ErrCapacity) {
		t.Fatalf("21st node returned %v", err)
	}
}

func TestNodePolicyCanBeIsolatedAndReset(t *testing.T) {
	registry, database, _ := newRegistry(t, 20)
	createNode(t, registry, "edge-a")
	createNode(t, registry, "edge-b")
	policy, changed, err := database.ChangePolicy(context.Background(), model.PolicyChange{
		ExpectedVersion: 1, Mode: "adaptive", ChallengeEnabled: true, SamplePercent: 25, TTLSeconds: 300,
	}, "edge-a")
	if err != nil || !changed || policy.Mode != "adaptive" {
		t.Fatalf("node policy was not changed: %+v %v %v", policy, changed, err)
	}
	other, err := database.Policy(context.Background(), "edge-b")
	if err != nil || other.Mode != "observe" {
		t.Fatalf("node policy leaked between nodes: %+v %v", other, err)
	}
	reset, err := registry.ResetPolicy(context.Background(), "edge-a", policy.Version)
	if err != nil || reset.Mode != "observe" || reset.Version < 1 {
		t.Fatalf("node policy reset failed: %+v %v", reset, err)
	}
}

func TestNodeHealthDoesNotRequireOptionalAgentGateway(t *testing.T) {
	registry, database, _ := newRegistry(t, 20)
	createNode(t, registry, "edge-a")
	for _, suffix := range []string{"-http", "-ssh"} {
		if err := database.Heartbeat(context.Background(), "edge-a"+suffix, 0); err != nil {
			t.Fatal(err)
		}
	}
	items, err := registry.List(context.Background())
	if err != nil || len(items) != 1 || items[0]["online"] != true {
		t.Fatalf("HTTP/SSH node should be online without Agent: %v %v", items, err)
	}
	if _, err := database.DB.Exec("UPDATE sensors SET last_seen=0 WHERE id='edge-a-ssh'"); err != nil {
		t.Fatal(err)
	}
	items, err = registry.List(context.Background())
	if err != nil || items[0]["online"] != false {
		t.Fatalf("stale SSH node should be offline: %v %v", items, err)
	}
}

func TestNodeListReportsEffectivePolicyAndRetainsExpiredOverride(t *testing.T) {
	registry, database, _ := newRegistry(t, 20)
	for _, id := range []string{"edge-global", "edge-local", "edge-expired"} {
		createNode(t, registry, id)
	}
	global, changed, err := database.ChangePolicy(context.Background(), model.PolicyChange{
		ExpectedVersion: 1, Mode: "adaptive", ChallengeEnabled: true, SamplePercent: 40, TTLSeconds: 300,
	}, "")
	if err != nil || !changed {
		t.Fatal(global, changed, err)
	}
	local, changed, err := database.ChangePolicy(context.Background(), model.PolicyChange{
		ExpectedVersion: global.Version, Mode: "paused", SamplePercent: 10, TTLSeconds: 300,
	}, "edge-local")
	if err != nil || !changed {
		t.Fatal(local, changed, err)
	}
	expiredAt := model.Epoch(time.Now().Add(-time.Minute))
	expired := model.Policy{Version: 7, Mode: "adaptive", ChallengeEnabled: true, SamplePercent: 25, ExpiresAt: &expiredAt}
	raw, err := json.Marshal(expired)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.DB.Exec("INSERT INTO node_policies(node_id,value) VALUES(?,?)", "edge-expired", string(raw)); err != nil {
		t.Fatal(err)
	}
	items, err := registry.List(context.Background())
	if err != nil || len(items) != 3 {
		t.Fatal(items, err)
	}
	for _, item := range items {
		id := item["id"].(string)
		policy, ok := item["effective_policy"].(model.Policy)
		if !ok {
			t.Fatalf("%s has no effective policy: %#v", id, item)
		}
		expectedSource := "override"
		if id == "edge-global" {
			expectedSource = "global"
			if policy.Mode != "adaptive" || !policy.ChallengeEnabled || policy.SamplePercent != 40 {
				t.Fatalf("inherited policy differs: %+v", policy)
			}
		} else if id == "edge-expired" {
			if policy.Mode != "observe" || policy.Version != 8 || policy.ChallengeEnabled || policy.ExpiresAt != nil || policy.SamplePercent != 25 {
				t.Fatalf("expired override did not follow Store.Policy semantics: %+v", policy)
			}
		} else if policy.Mode != "paused" {
			t.Fatalf("live override missing: %+v", policy)
		}
		if item["policy_source"] != expectedSource || item["policy_override"] != (expectedSource == "override") {
			t.Fatalf("incorrect policy provenance: %#v", item)
		}
	}
	if valid, err := database.VerifyAudit(context.Background()); err != nil || !valid {
		t.Fatalf("expiry audit invalid: %v", err)
	}
}
