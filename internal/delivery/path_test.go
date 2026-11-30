package delivery

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

func TestOutboxesPreserveLiteralDatabasePaths(t *testing.T) {
	ctx := context.Background()
	openers := map[string]func(string) (*sql.DB, error){
		"sensor": func(path string) (*sql.DB, error) {
			outbox, err := OpenOutbox(ctx, path, 10)
			if err != nil {
				return nil, err
			}
			return outbox.DB, nil
		},
		"agent": func(path string) (*sql.DB, error) {
			outbox, err := OpenAgentOutbox(ctx, path, 10)
			if err != nil {
				return nil, err
			}
			return outbox.DB, nil
		},
	}
	for name, open := range openers {
		for _, directory := range []string{"state %2F", "state # fragment", "state 中文"} {
			t.Run(name+"/"+directory, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), directory, "outbox.db")
				db, err := open(path)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = db.Close() })
				if _, err := db.ExecContext(ctx, "CREATE TABLE path_probe(value TEXT); INSERT INTO path_probe VALUES('retained')"); err != nil {
					t.Fatal(err)
				}
				if err := db.Close(); err != nil {
					t.Fatal(err)
				}
				if _, err := os.Stat(path); err != nil {
					t.Fatalf("database was not created at the literal path: %v", err)
				}
				db, err = open(path)
				if err != nil {
					t.Fatal(err)
				}
				var retained, journal string
				var synchronous int
				if err := db.QueryRowContext(ctx, "SELECT value FROM path_probe").Scan(&retained); err != nil || retained != "retained" {
					t.Fatalf("reopen lost data: value=%q err=%v", retained, err)
				}
				if err := db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journal); err != nil || journal != "wal" {
					t.Fatalf("WAL setting lost: mode=%q err=%v", journal, err)
				}
				if err := db.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&synchronous); err != nil || synchronous != 2 {
					t.Fatalf("durable writes setting lost: synchronous=%d err=%v", synchronous, err)
				}
			})
		}
	}
}
