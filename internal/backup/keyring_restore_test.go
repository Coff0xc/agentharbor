package backup

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Coff0xc/agentharbor/internal/evidence"
	"github.com/Coff0xc/agentharbor/internal/nodes"
	"github.com/Coff0xc/agentharbor/internal/store"
	"github.com/google/uuid"
)

func TestRestoreMigratesSchema7AndPreservesCurrentKey(t *testing.T) {
	ctx := context.Background()
	auditKey := strings.Repeat("m", 48)
	path := filepath.Join(t.TempDir(), "control.db")
	database, err := store.Open(ctx, path, auditKey)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := nodes.New(database, 10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.Create(ctx, nodes.CreateInput{ID: "edge", Label: "Edge", ControlURL: "https://hub.example.test"}); err != nil {
		t.Fatal(err)
	}
	key, err := registry.EvidenceKey(ctx, "edge")
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := evidence.Capture(key, "192.0.2.1", "http", "test", "test", uuid.New(), "edge-http", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	legacy, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.Exec("DROP TABLE node_evidence_key_history; PRAGMA user_version=7"); err != nil {
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}
	restoredPath, err := Restore(ctx, path, t.TempDir(), auditKey)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := store.Open(ctx, restoredPath, auditKey)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	var version, count int
	if err := restored.DB.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != store.SchemaVersion {
		t.Fatalf("schema %d: %v", version, err)
	}
	if err := restored.DB.QueryRow("SELECT COUNT(*) FROM node_evidence_key_history").Scan(&count); err != nil || count != 0 {
		t.Fatalf("migration created history: %d %v", count, err)
	}
	registry, err = nodes.New(restored, 10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.OpenEvidence(ctx, "edge", sealed); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.RotateEvidenceKey(ctx, "edge", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.OpenEvidence(ctx, "edge", sealed); err != nil {
		t.Fatalf("migrated history unreadable: %v", err)
	}
}
