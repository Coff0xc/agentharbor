package decoyjournal

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Coff0xc/agentharbor/internal/fernet"
	"github.com/google/uuid"
)

func TestVerifyCompleteSnapshotAndBackup(t *testing.T) {
	j, path, key := fixture(t, 1100)
	ctx := context.Background()
	if count, err := j.Verify(ctx); err != nil || count != 0 {
		t.Fatalf("empty journal: count=%d err=%v", count, err)
	}
	// Exceed List's 1000-event maximum to guard against partial verification.
	for range 1001 {
		if err := j.Record(ctx, sample()); err != nil {
			t.Fatal(err)
		}
	}
	ro, err := ReadOnly(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if count, err := ro.Verify(ctx); err != nil || count != 1001 {
		t.Fatalf("complete live WAL snapshot: count=%d err=%v", count, err)
	}
	after, err := os.Stat(path)
	if err != nil || after.Mode() != before.Mode() {
		t.Fatal("verification changed database permissions")
	}
	backup := filepath.Join(t.TempDir(), "snapshot.db")
	if err := j.Backup(ctx, backup); err != nil {
		t.Fatal(err)
	}
	copy, err := ReadOnly(backup, key)
	if err != nil {
		t.Fatal(err)
	}
	defer copy.Close()
	if count, err := copy.Verify(ctx); err != nil || count != 1001 {
		t.Fatalf("backup verification: count=%d err=%v", count, err)
	}
}

func TestVerifyDetectsEvidenceAndIndexTampering(t *testing.T) {
	changes := []struct {
		name, statement string
		value           any
	}{
		{"ciphertext", "UPDATE journal_events SET sealed=?", "invalid-ciphertext"},
		{"payload-hash", "UPDATE journal_events SET content_sha256=?", strings.Repeat("0", 64)},
		{"event-id", "UPDATE journal_events SET event_id=?", uuid.NewString()},
		{"scenario-id", "UPDATE journal_events SET scenario_id=?", "wrong-scenario"},
		{"revision", "UPDATE journal_events SET scenario_revision=?", 999},
		{"placement", "UPDATE journal_events SET placement_id=?", "wrong-placement"},
		{"credential", "UPDATE journal_events SET credential_id=?", "wrong-credential"},
		{"operation", "UPDATE journal_events SET operation=?", "credential_validated"},
		{"occurred-at", "UPDATE journal_events SET occurred_at=?", "2020-01-01T00:00:00Z"},
	}
	for _, change := range changes {
		t.Run(change.name, func(t *testing.T) {
			j, _, _ := fixture(t, 10)
			if err := j.Record(context.Background(), sample()); err != nil {
				t.Fatal(err)
			}
			if _, err := j.db.Exec(change.statement, change.value); err != nil {
				t.Fatal(err)
			}
			if count, err := j.Verify(context.Background()); !errors.Is(err, ErrIntegrity) || count != 0 {
				t.Fatalf("tampering accepted: count=%d err=%v", count, err)
			}
		})
	}
}

func TestVerifyChecksKeyAndCancellation(t *testing.T) {
	j, path, _ := fixture(t, 10)
	if err := j.Record(context.Background(), sample()); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadOnly(path, ""); !errors.Is(err, ErrConfiguration) {
		t.Fatalf("missing key: %v", err)
	}
	other, err := fernet.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReadOnly(path, other); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("wrong key: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if count, err := j.Verify(ctx); !errors.Is(err, context.Canceled) || count != 0 {
		t.Fatalf("cancelled: count=%d err=%v", count, err)
	}
	if _, err := j.db.Exec("UPDATE journal_meta SET key_check='invalid'"); err != nil {
		t.Fatal(err)
	}
	if count, err := j.Verify(context.Background()); !errors.Is(err, ErrKeyMismatch) || count != 0 {
		t.Fatalf("changed key check: count=%d err=%v", count, err)
	}
}
