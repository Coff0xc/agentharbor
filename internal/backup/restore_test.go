package backup

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Coff0xc/agentharbor/internal/store"
)

func TestRestoreValidatesAuditAndRequiresEmptyDestination(t *testing.T) {
	ctx := context.Background()
	auditKey := strings.Repeat("a", 48)
	sourceDir := t.TempDir()
	sourcePath := filepath.Join(sourceDir, "control.db")
	database, err := store.Open(ctx, sourcePath, auditKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Write(ctx, func(tx *sql.Tx) error {
		return database.Audit(ctx, tx, "fixture", map[string]any{"value": 1})
	}); err != nil {
		t.Fatal(err)
	}
	backupPath := filepath.Join(t.TempDir(), "backup.db")
	if err := database.Backup(ctx, backupPath); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	destination := t.TempDir()
	restoredPath, err := Restore(ctx, backupPath, destination, auditKey)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := store.Open(ctx, restoredPath, auditKey)
	if err != nil {
		t.Fatal(err)
	}
	valid, err := restored.VerifyAudit(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !valid {
		t.Fatal("restored audit chain invalid")
	}
	_ = restored.Close()
	if _, err := Restore(ctx, backupPath, destination, auditKey); err == nil {
		t.Fatal("restore accepted a non-empty destination")
	}
}

func TestRestoreRejectsWrongAuditKeyWithoutReplacingDestination(t *testing.T) {
	ctx := context.Background()
	sourceDir := t.TempDir()
	source, err := store.Open(ctx, filepath.Join(sourceDir, "control.db"), strings.Repeat("a", 48))
	if err != nil {
		t.Fatal(err)
	}
	if err := source.Write(ctx, func(tx *sql.Tx) error {
		return source.Audit(ctx, tx, "fixture", map[string]any{"value": 1})
	}); err != nil {
		t.Fatal(err)
	}
	backupPath := filepath.Join(t.TempDir(), "backup.db")
	if err := source.Backup(ctx, backupPath); err != nil {
		t.Fatal(err)
	}
	_ = source.Close()
	destination := t.TempDir()
	if _, err := Restore(ctx, backupPath, destination, strings.Repeat("b", 48)); err == nil {
		t.Fatal("restore accepted the wrong audit key")
	}
	if _, err := os.Stat(filepath.Join(destination, "control.db")); !os.IsNotExist(err) {
		t.Fatal("failed restore installed a database")
	}
}

func TestRestoreMigratesSchema3BackupToCurrent(t *testing.T) {
	ctx := context.Background()
	auditKey := strings.Repeat("c", 48)
	sourcePath := filepath.Join(t.TempDir(), "control.db")
	database, err := store.Open(ctx, sourcePath, auditKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Write(ctx, func(tx *sql.Tx) error {
		return database.Audit(ctx, tx, "schema3_fixture", map[string]any{"value": 3})
	}); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	legacy, err := sql.Open("sqlite", "file:"+filepath.ToSlash(sourcePath))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.ExecContext(ctx, "ALTER TABLE agent_events DROP COLUMN source_ref"); err != nil {
		legacy.Close()
		t.Fatal(err)
	}
	if _, err := legacy.ExecContext(ctx, "PRAGMA user_version=3"); err != nil {
		legacy.Close()
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}

	restoredPath, err := Restore(ctx, sourcePath, t.TempDir(), auditKey)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := store.Open(ctx, restoredPath, auditKey)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	var version int
	if err := restored.DB.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != store.SchemaVersion {
		t.Fatalf("restored schema version = %d, want %d", version, store.SchemaVersion)
	}
	var sourceRef string
	if err := restored.DB.QueryRowContext(ctx, `SELECT name FROM pragma_table_info('agent_events') WHERE name='source_ref'`).Scan(&sourceRef); err != nil {
		t.Fatalf("source_ref column missing after migration: %v", err)
	}
	var executionRef string
	if err := restored.DB.QueryRowContext(ctx, `SELECT name FROM pragma_table_info('agent_events') WHERE name='execution_ref'`).Scan(&executionRef); err != nil {
		t.Fatalf("execution_ref column missing after migration: %v", err)
	}
	valid, err := restored.VerifyAudit(ctx)
	if err != nil || !valid {
		t.Fatalf("audit verification after migration: valid=%v err=%v", valid, err)
	}
}
