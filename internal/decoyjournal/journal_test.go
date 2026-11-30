package decoyjournal

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/aidecoy"
	"github.com/Coff0xc/agentharbor/internal/fernet"
	"github.com/google/uuid"
)

func sample() aidecoy.Event {
	return aidecoy.Event{EventID: uuid.NewString(), ScenarioID: "atlas", ScenarioRevision: 2,
		PlacementID: "ops-config", CredentialID: "cred-12ab", Operation: "inference_requested", Outcome: "accepted",
		RequestModel: "atlas-small", MessageCount: 1, ToolCount: 1, ToolCallCount: 2,
		Excerpt: "private-evidence-sk-UNIQUE-NEVER-PLAINTEXT", PeerIP: "198.51.100.147", UserAgent: "private-agent-identifier",
		RawRequestSHA256: strings.Repeat("a", 64), OccurredAt: time.Now().UTC()}
}

func fixture(t *testing.T, capacity int) (*Journal, string, string) {
	t.Helper()
	t.Parallel()
	key, err := fernet.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "observations.db")
	j, err := Open(path, key, capacity)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.Close() })
	return j, path, key
}

func TestEncryptedPersistenceAndDurabilitySettings(t *testing.T) {
	j, path, key := fixture(t, 10)
	ctx := context.Background()
	event := sample()
	if err := j.Record(ctx, event); err != nil {
		t.Fatal(err)
	}
	var journalMode string
	var syncMode int
	if err := j.db.QueryRow("PRAGMA journal_mode").Scan(&journalMode); err != nil {
		t.Fatal(err)
	}
	if err := j.db.QueryRow("PRAGMA synchronous").Scan(&syncMode); err != nil {
		t.Fatal(err)
	}
	if journalMode != "wal" || syncMode != 2 {
		t.Fatalf("durability: %s/%d", journalMode, syncMode)
	}
	for _, suffix := range []string{"", "-wal"} {
		data, err := os.ReadFile(path + suffix)
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{key, event.Excerpt, event.PeerIP, event.UserAgent, event.RawRequestSHA256} {
			if bytes.Contains(data, []byte(secret)) {
				t.Fatalf("sensitive field found in %s", suffix)
			}
		}
	}
	got, err := j.Get(ctx, event.EventID)
	if err != nil || got != event {
		t.Fatalf("roundtrip mismatch: %v", err)
	}
	if _, err := j.Get(ctx, uuid.NewString()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing event: %v", err)
	}
}

func TestCapacityIdempotencyConflictAndCancellation(t *testing.T) {
	j, _, _ := fixture(t, 1)
	ctx := context.Background()
	one := sample()
	if err := j.Record(ctx, one); err != nil {
		t.Fatal(err)
	}
	if err := j.Record(ctx, one); err != nil {
		t.Fatalf("retry at capacity: %v", err)
	}
	conflict := one
	conflict.PeerIP = "203.0.113.4"
	if err := j.Record(ctx, conflict); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflict: %v", err)
	}
	if err := j.Record(ctx, sample()); !errors.Is(err, ErrFull) {
		t.Fatalf("capacity: %v", err)
	}
	stats, err := j.Stats(ctx)
	if err != nil || stats.Events != 1 || stats.Remaining != 0 {
		t.Fatalf("stats: %+v, %v", stats, err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := j.Record(cancelled, one); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
}

func TestReadOnlyMissingKeyMismatchAndPermissions(t *testing.T) {
	j, path, key := fixture(t, 20)
	missing := filepath.Join(t.TempDir(), "missing", "events.db")
	if _, err := ReadOnly(missing, key); err == nil {
		t.Fatal("created missing readonly db")
	}
	if _, err := os.Stat(filepath.Dir(missing)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("created readonly parent")
	}
	other, _ := fernet.GenerateKey()
	if _, err := ReadOnly(path, other); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("wrong reader key: %v", err)
	}
	if _, err := Open(path, other, 20); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("wrong writer key: %v", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	before, _ := os.Stat(path)
	ro, err := ReadOnly(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	after, _ := os.Stat(path)
	if before.Mode() != after.Mode() {
		t.Fatal("readonly open changed mode")
	}
	if err := ro.Record(context.Background(), sample()); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("readonly record: %v", err)
	}
	if _, err := ro.db.Exec("UPDATE journal_meta SET capacity=1"); err == nil {
		t.Fatal("readonly SQLite handle accepted a source database write")
	}
	if err := j.Record(context.Background(), sample()); err != nil {
		t.Fatal(err)
	}
	items, err := ro.List(context.Background(), 20)
	if err != nil || len(items) != 1 {
		t.Fatalf("reader missed live WAL: %v, %d", err, len(items))
	}
}

func TestReadOnlyObservesConcurrentWALAndBackup(t *testing.T) {
	j, _, key := fixture(t, 100)
	ctx := context.Background()
	ro, err := ReadOnly(j.path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	var wg sync.WaitGroup
	errCh := make(chan error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 25 {
			if err := j.Record(ctx, sample()); err != nil {
				errCh <- err
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for range 25 {
			if _, err := ro.List(ctx, 100); err != nil {
				errCh <- err
				return
			}
		}
	}()
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	items, err := ro.List(ctx, 100)
	if err != nil || len(items) != 25 {
		t.Fatalf("live read: %v / %d", err, len(items))
	}
	backup := filepath.Join(t.TempDir(), "snapshot.db")
	sourceBefore := make(map[string][]byte)
	for _, suffix := range []string{"", "-wal"} {
		sourceBefore[suffix], err = os.ReadFile(j.path + suffix)
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := ro.Backup(ctx, backup); err != nil {
		t.Fatalf("readonly snapshot: %v", err)
	}
	for suffix, before := range sourceBefore {
		after, err := os.ReadFile(j.path + suffix)
		if err != nil || !bytes.Equal(before, after) {
			t.Fatalf("snapshot changed source %q: %v", suffix, err)
		}
	}
	if err := ro.Backup(ctx, backup); err == nil {
		t.Fatal("overwrote existing snapshot")
	}
	if err := j.Record(ctx, sample()); err != nil {
		t.Fatal(err)
	}
	copy, err := ReadOnly(backup, key)
	if err != nil {
		t.Fatal(err)
	}
	defer copy.Close()
	saved, err := copy.List(ctx, 100)
	if err != nil || len(saved) != 25 {
		t.Fatalf("snapshot lost WAL consistency: %v / %d", err, len(saved))
	}
	var integrity string
	if err = copy.db.QueryRow("PRAGMA integrity_check").Scan(&integrity); err != nil || integrity != "ok" {
		t.Fatalf("snapshot integrity: %v", err)
	}
}

func TestConcurrentWritersNeverExceedCapacity(t *testing.T) {
	j, path, key := fixture(t, 1)
	other, err := Open(path, key, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	start := make(chan struct{})
	out := make(chan error, 2)
	for _, writer := range []*Journal{j, other} {
		go func(w *Journal) { <-start; out <- w.Record(context.Background(), sample()) }(writer)
	}
	close(start)
	first, second := <-out, <-out
	if !((first == nil && errors.Is(second, ErrFull)) || (second == nil && errors.Is(first, ErrFull))) {
		t.Fatalf("concurrent results: %v / %v", first, second)
	}
}

func TestTamperAndInvalidMetadataAreRejected(t *testing.T) {
	j, _, _ := fixture(t, 10)
	ctx := context.Background()
	event := sample()
	bad := event
	bad.ScenarioID = "private secret\n"
	if err := j.Record(ctx, bad); !errors.Is(err, ErrInvalidEvent) {
		t.Fatalf("unsafe metadata: %v", err)
	}
	if err := j.Record(ctx, event); err != nil {
		t.Fatal(err)
	}
	if _, err := j.db.Exec("UPDATE journal_events SET scenario_id='other' WHERE event_id=?", event.EventID); err != nil {
		t.Fatal(err)
	}
	if _, err := j.Get(ctx, event.EventID); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("index tamper: %v", err)
	}
	if _, err := j.List(ctx, 10); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("list tamper: %v", err)
	}
}

func TestIdempotentRetryRejectsCorruptedStoredEvidence(t *testing.T) {
	for _, update := range []string{
		"UPDATE journal_events SET sealed='corrupt'",
		"UPDATE journal_events SET placement_id='other-placement'",
	} {
		t.Run(update, func(t *testing.T) {
			j, _, _ := fixture(t, 1)
			event := sample()
			if err := j.Record(context.Background(), event); err != nil {
				t.Fatal(err)
			}
			if _, err := j.db.Exec(update); err != nil {
				t.Fatal(err)
			}
			if err := j.Record(context.Background(), event); !errors.Is(err, ErrIntegrity) {
				t.Fatalf("corrupt retained event acknowledged as durable: %v", err)
			}
		})
	}
}
