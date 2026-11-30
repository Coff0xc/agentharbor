package delivery

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/model"

	"github.com/google/uuid"
)

func testObservation(index int) model.Observation {
	return model.Observation{
		EventID: uuid.New(), SensorID: "edge-01-http", SessionKey: strings.Repeat("a", 64),
		PeerRef: strings.Repeat("b", 24), Transport: "http", Target: "root", Method: "GET",
		Signals: []model.Signal{}, Canary: "", Evidence: "",
	}
}

func TestOutboxPersistsBatchesAndDeduplicates(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "outbox.db")
	outbox, err := OpenOutbox(ctx, path, 100)
	if err != nil {
		t.Fatal(err)
	}
	first := testObservation(0)
	if err := outbox.Put(ctx, first); err != nil {
		t.Fatal(err)
	}
	if err := outbox.Put(ctx, first); err != nil {
		t.Fatalf("duplicate event was not idempotent: %v", err)
	}
	for index := 0; index < 74; index++ {
		if err := outbox.Put(ctx, testObservation(index)); err != nil {
			t.Fatal(err)
		}
	}
	pending, err := outbox.Pending(ctx)
	if err != nil || pending != 75 {
		t.Fatalf("pending=%d err=%v", pending, err)
	}
	if err := outbox.Close(); err != nil {
		t.Fatal(err)
	}

	outbox, err = OpenOutbox(ctx, path, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer outbox.Close()
	firstBatch, err := outbox.Batch(ctx)
	if err != nil || len(firstBatch) != 50 {
		t.Fatalf("first batch=%d err=%v", len(firstBatch), err)
	}
	for _, observation := range firstBatch {
		if err := outbox.Remove(ctx, observation.EventID.String()); err != nil {
			t.Fatal(err)
		}
	}
	secondBatch, err := outbox.Batch(ctx)
	if err != nil || len(secondBatch) != 25 {
		t.Fatalf("second batch=%d err=%v", len(secondBatch), err)
	}
	if secondBatch[0].EventID == first.EventID {
		t.Fatal("duplicate event was stored twice")
	}
}

func TestOutboxRejectsOverflowAndInvalidStoredDocuments(t *testing.T) {
	ctx := context.Background()
	outbox, err := OpenOutbox(ctx, filepath.Join(t.TempDir(), "outbox.db"), 10)
	if err != nil {
		t.Fatal(err)
	}
	defer outbox.Close()
	observations := make([]model.Observation, 0, 10)
	for index := 0; index < 10; index++ {
		observation := testObservation(index)
		observations = append(observations, observation)
		if err := outbox.Put(ctx, observation); err != nil {
			t.Fatal(err)
		}
	}
	if err := outbox.Put(ctx, testObservation(99)); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("overflow returned %v", err)
	}
	if err := outbox.Put(ctx, observations[0]); err != nil {
		t.Fatalf("existing event at capacity was not idempotent: %v", err)
	}

	raw, err := json.Marshal(observations[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := outbox.DB.ExecContext(ctx, "UPDATE outbox SET payload=? WHERE id=?",
		string(raw)+"{}", observations[0].EventID.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := outbox.Batch(ctx); err == nil || !strings.Contains(err.Error(), "trailing") {
		t.Fatalf("trailing document was accepted: %v", err)
	}
}

func TestLifecycleCapacityReservesOrdinaryQueue(t *testing.T) {
	ctx := context.Background()
	outbox, err := OpenOutbox(ctx, filepath.Join(t.TempDir(), "outbox.db"), 10)
	if err != nil {
		t.Fatal(err)
	}
	defer outbox.Close()
	for index := 0; index < 10; index++ {
		observation := testObservation(index)
		observation.Transport, observation.Method, observation.Target = "ssh", "SSH", "ssh_connection"
		observation.Lifecycle = &model.SSHLifecycle{ConnectionID: uuid.NewString(), Stage: "connected"}
		if err := outbox.Put(ctx, observation); err != nil {
			t.Fatal(err)
		}
	}
	if err := outbox.Put(ctx, testObservation(20)); err != nil {
		t.Fatalf("lifecycle evidence consumed ordinary queue capacity: %v", err)
	}
	for index := 0; index < 9; index++ {
		if err := outbox.Put(ctx, testObservation(30+index)); err != nil {
			t.Fatal(err)
		}
	}
	if err := outbox.Put(ctx, testObservation(50)); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("ordinary lane ignored independent capacity: %v", err)
	}
	stats, err := outbox.Stats(ctx)
	if err != nil || stats.Ordinary != 10 || stats.Lifecycle != 10 {
		t.Fatalf("independent lane counts: %+v %v", stats, err)
	}
}

func TestOutboxMigrationPreservesOriginalPayloadAndOldSQL(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "outbox.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("CREATE TABLE outbox(id TEXT PRIMARY KEY,payload TEXT NOT NULL,created REAL NOT NULL)"); err != nil {
		t.Fatal(err)
	}
	observation := testObservation(0)
	observation.Transport, observation.Method, observation.Target = "ssh", "SSH", "ssh_connection"
	observation.Lifecycle = &model.SSHLifecycle{ConnectionID: uuid.NewString(), Stage: "connected"}
	raw, err := json.Marshal(observation)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO outbox(id,payload,created) VALUES(?,?,?)", observation.EventID.String(), string(raw), 123.0); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	outbox, err := OpenOutbox(ctx, path, 10)
	if err != nil {
		t.Fatal(err)
	}
	defer outbox.Close()
	var stored, lane string
	var created float64
	if err := outbox.DB.QueryRow("SELECT payload,created,lane FROM outbox WHERE id=?", observation.EventID.String()).Scan(&stored, &created, &lane); err != nil || stored != string(raw) || created != 123 || lane != string(LifecycleLane) {
		t.Fatalf("migration changed original evidence: created=%v lane=%s err=%v", created, lane, err)
	}
	ordinary := testObservation(1)
	ordinaryRaw, _ := json.Marshal(ordinary)
	if _, err := outbox.DB.Exec("INSERT INTO outbox(id,payload,created) VALUES(?,?,?)", ordinary.EventID.String(), string(ordinaryRaw), 124.0); err != nil {
		t.Fatalf("old binary insert no longer works: %v", err)
	}
	if batch, err := outbox.Batch(ctx); err != nil || len(batch) != 2 || batch[0].EventID != observation.EventID {
		t.Fatalf("old FIFO reader cannot see retained records: count=%d err=%v", len(batch), err)
	}
}

func TestDeferredPayloadIsRetainedAndAutomaticallyBecomesEligible(t *testing.T) {
	ctx := context.Background()
	outbox, err := OpenOutbox(ctx, filepath.Join(t.TempDir(), "outbox.db"), 10)
	if err != nil {
		t.Fatal(err)
	}
	defer outbox.Close()
	observation := testObservation(0)
	if err := outbox.Put(ctx, observation); err != nil {
		t.Fatal(err)
	}
	var before string
	if err := outbox.DB.QueryRow("SELECT payload FROM outbox WHERE id=?", observation.EventID.String()).Scan(&before); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := outbox.Defer(ctx, observation.EventID.String(), 422, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, found, err := outbox.Next(ctx, OrdinaryLane, now); err != nil || found {
		t.Fatalf("deferred record retried immediately: %v %v", found, err)
	}
	if got, found, err := outbox.Next(ctx, OrdinaryLane, now.Add(time.Minute)); err != nil || !found || got.EventID != observation.EventID {
		t.Fatalf("retained record did not become eligible: %v %v", found, err)
	}
	var after string
	if err := outbox.DB.QueryRow("SELECT payload FROM outbox WHERE id=?", observation.EventID.String()).Scan(&after); err != nil || before != after {
		t.Fatalf("deferral changed ciphertext or payload: %v", err)
	}
	stats, err := outbox.Stats(ctx)
	if err != nil || stats.Deferred != 1 || stats.RetryAttempts != 1 || stats.DeferredByStatus[422] != 1 {
		t.Fatalf("deferral is not observable: %+v %v", stats, err)
	}
	for _, status := range []int{401, 403, 429, 503} {
		if err := outbox.Defer(ctx, observation.EventID.String(), status, now); err == nil {
			t.Fatalf("recoverable status %d was deferred as invalid payload", status)
		}
	}
}
