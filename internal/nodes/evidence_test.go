package nodes

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/Coff0xc/agentharbor/internal/evidence"
	"github.com/Coff0xc/agentharbor/internal/store"
	"github.com/google/uuid"
)

func TestEvidenceHistoryBoundedWrappedAndSurvivesRestartRevocation(t *testing.T) {
	ctx := context.Background()
	registry, database, auditKey := newRegistry(t, 20)
	createNode(t, registry, "edge")
	createNode(t, registry, "other")
	var ciphertexts, keys []string
	for version := 1; version <= MaxHistoricalEvidenceKeys+1; version++ {
		key, err := registry.EvidenceKey(ctx, "edge")
		if err != nil {
			t.Fatal(err)
		}
		sealed, err := evidence.Capture(key, "192.0.2.4", "http", "GET /config", "test", uuid.New(), "edge-http", nil)
		if err != nil {
			t.Fatal(err)
		}
		keys, ciphertexts = append(keys, key), append(ciphertexts, sealed)
		if version <= MaxHistoricalEvidenceKeys {
			if _, err := registry.RotateEvidenceKey(ctx, "edge", version); err != nil {
				t.Fatal(err)
			}
		}
	}
	var before string
	if err := database.DB.QueryRow("SELECT evidence_key FROM nodes WHERE id='edge'").Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.RotateEvidenceKey(ctx, "edge", MaxHistoricalEvidenceKeys+1); !errors.Is(err, ErrEvidenceKeyCapacity) || !errors.Is(err, ErrCapacity) {
		t.Fatalf("full history did not refuse rotation: %v", err)
	}
	var after string
	var version, count int
	if err := database.DB.QueryRow("SELECT evidence_key,version FROM nodes WHERE id='edge'").Scan(&after, &version); err != nil {
		t.Fatal(err)
	}
	if before != after || version != MaxHistoricalEvidenceKeys+1 {
		t.Fatal("rejected rotation mutated current key or version")
	}
	rows, err := database.DB.Query("SELECT wrapped_key FROM node_evidence_key_history WHERE node_id='edge'")
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var wrapped string
		if err := rows.Scan(&wrapped); err != nil {
			t.Fatal(err)
		}
		for _, key := range keys {
			if strings.Contains(wrapped, key) {
				t.Fatal("history contains a plaintext key")
			}
		}
		count++
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		t.Fatal(err)
	}
	if count != MaxHistoricalEvidenceKeys {
		t.Fatalf("unexpected history size %d", count)
	}
	if _, err := registry.Credential(ctx, "edge", version, false); err != nil {
		t.Fatal(err)
	}
	path := database.Path
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := store.Open(ctx, path, auditKey)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	registry, err = New(reopened, 20)
	if err != nil {
		t.Fatal(err)
	}
	for _, sealed := range ciphertexts {
		if _, err := registry.OpenEvidence(ctx, "edge", sealed); err != nil {
			t.Fatalf("revoked node historical evidence lost: %v", err)
		}
		if _, err := registry.OpenEvidence(ctx, "other", sealed); !errors.Is(err, ErrInvalidEvidence) {
			t.Fatalf("cross-node key lookup: %v", err)
		}
	}
	if valid, err := reopened.VerifyAudit(ctx); err != nil || !valid {
		t.Fatalf("audit invalid: %v", err)
	}
	entries, err := reopened.AuditEntries(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		for _, key := range keys {
			if strings.Contains(entry["detail"].(string), key) {
				t.Fatal("audit exposed key")
			}
		}
	}
}

func TestEvidenceRotationConcurrentVersionAndStorageFailure(t *testing.T) {
	ctx := context.Background()
	registry, database, _ := newRegistry(t, 20)
	createNode(t, registry, "edge")
	results := make(chan error, 2)
	var wait sync.WaitGroup
	for range 2 {
		wait.Add(1)
		go func() { defer wait.Done(); _, err := registry.RotateEvidenceKey(ctx, "edge", 1); results <- err }()
	}
	wait.Wait()
	close(results)
	success, conflicts := 0, 0
	for err := range results {
		if err == nil {
			success++
		} else if errors.Is(err, ErrConflict) {
			conflicts++
		} else {
			t.Fatal(err)
		}
	}
	if success != 1 || conflicts != 1 {
		t.Fatalf("success=%d conflicts=%d", success, conflicts)
	}
	if _, err := registry.OpenEvidence(ctx, "edge", "invalid"); !errors.Is(err, ErrInvalidEvidence) {
		t.Fatalf("invalid ciphertext: %v", err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.OpenEvidence(ctx, "edge", "invalid"); err == nil || errors.Is(err, ErrInvalidEvidence) {
		t.Fatalf("storage error swallowed: %v", err)
	}
}
