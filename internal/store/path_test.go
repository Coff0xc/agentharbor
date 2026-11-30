package store

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStoreReopensLiteralDatabasePath(t *testing.T) {
	for _, directory := range []string{"state %2F", "state # fragment"} {
		t.Run(directory, func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), directory, "control.db")
			key := strings.Repeat("a", 48)
			database, err := Open(ctx, path, key)
			if err != nil {
				t.Fatal(err)
			}
			defer database.Close()
			if err := database.Write(ctx, func(tx *sql.Tx) error {
				return database.Audit(ctx, tx, "literal_path_probe", map[string]any{"retained": true})
			}); err != nil {
				t.Fatal(err)
			}
			if err := database.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(path); err != nil {
				t.Fatalf("database missing at literal path: %v", err)
			}
			reopened, err := Open(ctx, path, key)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			var count, foreignKeys int
			if err := reopened.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM audit WHERE action='literal_path_probe'").Scan(&count); err != nil || count != 1 {
				t.Fatalf("audit event lost after reopen: count=%d err=%v", count, err)
			}
			if valid, err := reopened.VerifyAudit(ctx); err != nil || !valid {
				t.Fatalf("audit chain invalid after reopen: valid=%v err=%v", valid, err)
			}
			if err := reopened.DB.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&foreignKeys); err != nil || foreignKeys != 1 {
				t.Fatalf("foreign key enforcement lost: enabled=%d err=%v", foreignKeys, err)
			}
		})
	}
}
