package app

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/backup"
	"github.com/Coff0xc/agentharbor/internal/delivery"
	"github.com/Coff0xc/agentharbor/internal/evidence"
	"github.com/Coff0xc/agentharbor/internal/fernet"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/nodes"
	"github.com/Coff0xc/agentharbor/internal/store"
	"github.com/google/uuid"
)

func TestRestoredKeyringVerifiesOldCiphertextAndNonemptyOutbox(t *testing.T) {
	ctx := context.Background()
	auditKey := strings.Repeat("r", 48)
	database, err := store.Open(ctx, filepath.Join(t.TempDir(), "control.db"), auditKey)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	registry, err := nodes.New(database, 10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.Create(ctx, nodes.CreateInput{ID: "edge", Label: "Edge", ControlURL: "https://hub.example.test"}); err != nil {
		t.Fatal(err)
	}
	oldKey, err := registry.EvidenceKey(ctx, "edge")
	if err != nil {
		t.Fatal(err)
	}
	box, err := delivery.OpenOutbox(ctx, filepath.Join(t.TempDir(), "pending.db"), 10)
	if err != nil {
		t.Fatal(err)
	}
	defer box.Close()
	observation := model.Observation{EventID: uuid.New(), SensorID: "edge-http", SessionKey: strings.Repeat("a", 64), PeerRef: strings.Repeat("b", 24), Transport: "http", Target: "config", Method: "GET", Signals: []model.Signal{}}
	observation.Evidence, err = evidence.Capture(oldKey, "192.0.2.44", "http", "GET /.env", "synthetic", observation.EventID, observation.SensorID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := box.Put(ctx, observation); err != nil {
		t.Fatal(err)
	}
	// Persist an independently readable Agent event under the retired key too.
	agentID := uuid.New()
	agentSealed, err := evidence.Capture(oldKey, "192.0.2.44", "agent", "agent read", "synthetic", agentID, "edge-agent", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.InsertAgentEvent(ctx, store.AgentEventRecord{ID: agentID.String(), NodeID: "edge", AgentRef: strings.Repeat("c", 32), PrincipalRef: strings.Repeat("d", 32), ExecutionRef: strings.Repeat("e", 32), Action: "read", ResourceRef: strings.Repeat("f", 32), SourceRef: "test", Decision: "observed", Reasons: []string{}, Evidence: agentSealed, Created: model.Epoch(time.Now())}, 100); err != nil {
		t.Fatal(err)
	}
	rotated, err := registry.RotateEvidenceKey(ctx, "edge", 1)
	if err != nil {
		t.Fatal(err)
	}
	controlBackup := filepath.Join(t.TempDir(), "control-backup.db")
	queueBackup := filepath.Join(t.TempDir(), "outbox-backup.db")
	if err := database.Backup(ctx, controlBackup); err != nil {
		t.Fatal(err)
	}
	if err := (&store.Store{DB: box.DB}).Backup(ctx, queueBackup); err != nil {
		t.Fatal(err)
	}
	restoredPath, err := backup.Restore(ctx, controlBackup, t.TempDir(), auditKey)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := store.Open(ctx, restoredPath, auditKey)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	restoredRegistry, err := nodes.New(restored, 10)
	if err != nil {
		t.Fatal(err)
	}
	record, found, err := restored.AgentEvent(ctx, agentID.String())
	if err != nil || !found || record.Evidence != agentSealed {
		t.Fatal("restored ciphertext changed or missing")
	}
	if _, err := restoredRegistry.OpenEvidence(ctx, "edge", record.Evidence); err != nil {
		t.Fatalf("restored history unreadable: %v", err)
	}
	t.Setenv("TRAP_EVIDENCE_KEY", rotated["evidence_key"].(string))
	t.Setenv("TRAP_NODE_ID", "edge")
	t.Setenv("TRAP_AUDIT_KEY", auditKey)
	var stdout, stderr bytes.Buffer
	args := []string{"outbox-verify", "--database", queueBackup}
	if err := Run(ctx, args, &stdout, &stderr); err == nil {
		t.Fatal("current-key-only verifier accepted retired ciphertext")
	}
	stdout.Reset()
	stderr.Reset()
	args = append(args, "--control-database", restoredPath)
	if err := Run(ctx, args, &stdout, &stderr); err != nil {
		t.Fatalf("restored queue/keyring pairing failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "1 observations, 1 encrypted evidence records") {
		t.Fatal("nonempty queue not verified")
	}
	for _, secret := range []string{oldKey, rotated["evidence_key"].(string), "192.0.2.44", observation.EventID.String()} {
		if strings.Contains(stdout.String()+stderr.String(), secret) {
			t.Fatal("verification leaked secret")
		}
	}
	for _, badEnv := range []string{"TRAP_NODE_ID", "TRAP_AUDIT_KEY"} {
		t.Run(badEnv, func(t *testing.T) {
			t.Setenv(badEnv, "wrong")
			stdout.Reset()
			if err := Run(ctx, args, &stdout, &stderr); err == nil || stdout.Len() != 0 {
				t.Fatal("wrong keyring identity accepted")
			}
		})
	}
	otherKey, err := fernet.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, badKey := range []string{"", "invalid", otherKey} {
		t.Run("unpaired-node-key", func(t *testing.T) {
			t.Setenv("TRAP_EVIDENCE_KEY", badKey)
			stdout.Reset()
			if err := Run(ctx, args, &stdout, &stderr); err == nil || stdout.Len() != 0 {
				t.Fatal("recovery accepted a node key not paired with its control registry")
			}
		})
	}
	// A node still using a retained key remains a valid paired deployment.
	t.Setenv("TRAP_EVIDENCE_KEY", oldKey)
	stdout.Reset()
	if err := Run(ctx, args, &stdout, &stderr); err != nil {
		t.Fatal("retained node key should remain paired", err)
	}
}
