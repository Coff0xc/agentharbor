package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/google/uuid"
)

func TestDeliveryStateAdvancesForwardOnly(t *testing.T) {
	ctx := context.Background()
	value, err := Open(ctx, filepath.Join(t.TempDir(), "control.db"), strings.Repeat("a", 48))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = value.Close() })
	if _, err := value.DB.Exec(`INSERT INTO nodes(id,label,token_hash,persona_seed,version,created,revoked,evidence_key)
		VALUES('edge-01','Edge',?,?,1,0,0,'')`, strings.Repeat("d", 64), strings.Repeat("e", 64)); err != nil {
		t.Fatal(err)
	}
	decoy, err := value.CreateDecoy(ctx, DecoyInput{NodeID: "edge-01", Transport: "http", Label: "config", Body: "synthetic", MediaType: "text/plain"})
	if err != nil {
		t.Fatal(err)
	}
	event := uuid.NewString()
	err = value.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO decoy_hits(event_id,decoy_id,generation,disposition,created) VALUES(?,?,?,?,?)", event, decoy.ID, 1, "malicious", model.Epoch(time.Now())); err != nil {
			return err
		}
		return value.RecordDecoyOutcomeTx(ctx, tx, event, "resolved", "generated", "GET")
	})
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := value.RecordDecoyDelivery(ctx, "other-node", event, "write_succeeded"); !errors.Is(err, ErrDeliveryForbidden) || changed {
		t.Fatalf("foreign node advanced delivery: changed=%v err=%v", changed, err)
	}
	if changed, err := value.RecordDecoyDelivery(ctx, "edge-01", event, "generated"); err == nil || changed {
		t.Fatalf("backwards transition accepted: changed=%v err=%v", changed, err)
	}
	if changed, err := value.RecordDecoyDelivery(ctx, "edge-01", event, "write_succeeded"); err != nil || !changed {
		t.Fatalf("write receipt rejected: changed=%v err=%v", changed, err)
	}
	if changed, err := value.RecordDecoyDelivery(ctx, "edge-01", event, "write_succeeded"); err != nil || changed {
		t.Fatalf("duplicate receipt changed state: changed=%v err=%v", changed, err)
	}
	var state string
	if err := value.DB.QueryRow("SELECT delivery_state FROM decoy_hit_outcomes WHERE event_id=?", event).Scan(&state); err != nil || state != "write_succeeded" {
		t.Fatalf("delivery state=%q err=%v", state, err)
	}
}
