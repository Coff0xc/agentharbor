package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteTransactionsAreSerialized(t *testing.T) {
	value, err := Open(context.Background(), filepath.Join(t.TempDir(), "control.db"), strings.Repeat("d", 48))
	if err != nil {
		t.Fatal(err)
	}
	defer value.Close()
	const workers = 32
	errs := make(chan error, workers)
	for index := 0; index < workers; index++ {
		go func(index int) {
			errs <- value.Write(context.Background(), func(tx *sql.Tx) error {
				return value.Audit(context.Background(), tx, "test", map[string]any{"index": index})
			})
		}(index)
	}
	for index := 0; index < workers; index++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	valid, err := value.VerifyAudit(context.Background())
	if err != nil || !valid {
		t.Fatalf("audit chain invalid: %v", err)
	}
}
