package app

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/aidecoy"
	"github.com/Coff0xc/agentharbor/internal/decoyjournal"
	"github.com/Coff0xc/agentharbor/internal/fernet"
	"github.com/google/uuid"
)

func TestAIVerifyCLICompleteTamperedAndMissingKey(t *testing.T) {
	key, err := fernet.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "events.db")
	journal, err := decoyjournal.Open(path, key, 10)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	event := aidecoy.Event{
		EventID: uuid.NewString(), ScenarioID: "verify-test", ScenarioRevision: 1,
		PlacementID: "config", CredentialID: "cred-verify", Operation: "inference_requested", Outcome: "accepted",
		RequestModel: "verify-model", MessageCount: 1, PeerIP: "198.51.100.9",
		UserAgent: "never-print-this-agent", Excerpt: "never-print-this-evidence",
		RawRequestSHA256: strings.Repeat("a", 64), OccurredAt: time.Now().UTC(),
	}
	if err := journal.Record(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	args := []string{"ai-verify", "--database", path}
	var stdout, stderr bytes.Buffer
	t.Setenv("TRAP_AIDECOY_EVIDENCE_KEY", key)
	if err := Run(context.Background(), args, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "1 retained events") {
		t.Fatal("verified count missing")
	}
	for _, secret := range []string{key, event.PeerIP, event.Excerpt, event.UserAgent, event.EventID} {
		if strings.Contains(stdout.String()+stderr.String(), secret) {
			t.Fatal("CLI disclosed evidence or key")
		}
	}
	stdout.Reset()
	stderr.Reset()
	t.Setenv("TRAP_AIDECOY_EVIDENCE_KEY", "")
	if err := Run(context.Background(), args, &stdout, &stderr); !errors.Is(err, decoyjournal.ErrConfiguration) || stdout.Len() != 0 {
		t.Fatalf("missing key accepted or printed success: %v", err)
	}
	other, err := fernet.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TRAP_AIDECOY_EVIDENCE_KEY", other)
	if err := Run(context.Background(), args, &stdout, &stderr); !errors.Is(err, decoyjournal.ErrKeyMismatch) || stdout.Len() != 0 {
		t.Fatalf("wrong key accepted or printed success: %v", err)
	}
	t.Setenv("TRAP_AIDECOY_EVIDENCE_KEY", key)
	db, err := sql.Open("sqlite", filepath.ToSlash(path))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("UPDATE journal_events SET credential_id='other-credential'"); err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), args, &stdout, &stderr); !errors.Is(err, decoyjournal.ErrIntegrity) || stdout.Len() != 0 {
		t.Fatalf("tampered index accepted or printed success: %v", err)
	}
}
