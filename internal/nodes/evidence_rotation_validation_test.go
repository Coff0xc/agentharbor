package nodes

import (
	"context"
	"testing"

	"github.com/Coff0xc/agentharbor/internal/fernet"
)

func TestEvidenceRotationRejectsCorruptKeyringWithoutMutation(t *testing.T) {
	for _, kind := range []string{"current_ciphertext", "current_format", "history_ciphertext", "history_format", "missing_current_with_history"} {
		t.Run(kind, func(t *testing.T) {
			ctx := context.Background()
			registry, database, _ := newRegistry(t, 20)
			createNode(t, registry, "edge")
			if _, err := registry.RotateEvidenceKey(ctx, "edge", 1); err != nil {
				t.Fatal(err)
			}
			vault, err := fernet.ParseKey(registry.Wrapping)
			if err != nil {
				t.Fatal(err)
			}
			invalidFormat, err := vault.Encrypt([]byte("invalid-fernet-key"))
			if err != nil {
				t.Fatal(err)
			}
			query, replacement := "UPDATE nodes SET evidence_key=? WHERE id='edge'", "invalid-wrapped-key"
			switch kind {
			case "current_format":
				replacement = invalidFormat
			case "history_ciphertext":
				query = "UPDATE node_evidence_key_history SET wrapped_key=? WHERE node_id='edge'"
			case "history_format":
				query, replacement = "UPDATE node_evidence_key_history SET wrapped_key=? WHERE node_id='edge'", invalidFormat
			case "missing_current_with_history":
				replacement = ""
			}
			if _, err := database.DB.Exec(query, replacement); err != nil {
				t.Fatal(err)
			}
			type snapshot struct {
				key, history          string
				version, count, audit int
			}
			read := func() snapshot {
				t.Helper()
				var result snapshot
				if err := database.DB.QueryRow(`SELECT evidence_key,version,
 (SELECT COUNT(*) FROM node_evidence_key_history WHERE node_id='edge'),
 (SELECT group_concat(wrapped_key,'|') FROM node_evidence_key_history WHERE node_id='edge'),
 (SELECT COUNT(*) FROM audit) FROM nodes WHERE id='edge'`).Scan(&result.key, &result.version, &result.count, &result.history, &result.audit); err != nil {
					t.Fatal(err)
				}
				return result
			}
			before := read()
			if result, err := registry.RotateEvidenceKey(ctx, "edge", before.version); err == nil || result != nil {
				t.Fatal("corrupt keyring rotation returned success")
			}
			if after := read(); after != before {
				t.Fatal("failed rotation changed key, version, history, or audit")
			}
		})
	}
}
