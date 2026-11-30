package agentstate

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestStateReopensLiteralDatabasePath(t *testing.T) {
	for _, directory := range []string{"state %2F", "state # fragment"} {
		t.Run(directory, func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), directory, "agent-state.db")
			store, err := Open(ctx, path, testKey)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			token := newExecution(t, store, testScope)
			if _, _, err := store.Put(ctx, testScope, token, "plan.txt", "text/plain", []byte("retained")); err != nil {
				t.Fatal(err)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(path); err != nil {
				t.Fatalf("database missing at literal path: %v", err)
			}
			reopened, err := Open(ctx, path, testKey)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			object, err := reopened.Get(ctx, testScope, token, "plan.txt")
			if err != nil || string(object.Content) != "retained" || object.Version != 1 {
				t.Fatalf("object or execution capability lost after reopen: object=%+v err=%v", object, err)
			}
		})
	}
}
