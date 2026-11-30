package delivery

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/model"

	"github.com/google/uuid"
)

func TestBackpressureSurvivesRestartPreservesHeadAndOtherLane(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "outbox.db")
	outbox, err := OpenOutbox(ctx, path, 10)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = outbox.Close() }()
	head, tail, ordinary := testObservation(0), testObservation(1), testObservation(2)
	for _, observation := range []*model.Observation{&head, &tail} {
		observation.Transport, observation.Method, observation.Target = "ssh", "SSH", "ssh_connection"
		observation.Lifecycle = &model.SSHLifecycle{ConnectionID: uuid.NewString(), Stage: "connected"}
	}
	for index, observation := range []model.Observation{head, tail, ordinary} {
		if err := outbox.Put(ctx, observation); err != nil {
			t.Fatal(err)
		}
		if _, err := outbox.DB.Exec("UPDATE outbox SET created=? WHERE id=?", index, observation.EventID.String()); err != nil {
			t.Fatal(err)
		}
	}
	var before string
	if err := outbox.DB.QueryRow("SELECT payload FROM outbox WHERE id=?", head.EventID.String()).Scan(&before); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := outbox.RetryLater(ctx, head.EventID.String(), 503, time.Minute, now); err != nil {
		t.Fatal(err)
	}
	if err := outbox.Close(); err != nil {
		t.Fatal(err)
	}
	outbox, err = OpenOutbox(ctx, path, 10)
	if err != nil {
		t.Fatal(err)
	}
	if _, found, err := outbox.Next(ctx, LifecycleLane, now.Add(59*time.Second)); err != nil || found {
		t.Fatalf("restarted lane retried early or skipped its head: found=%v err=%v", found, err)
	}
	if got, found, err := outbox.Next(ctx, OrdinaryLane, now); err != nil || !found || got.EventID != ordinary.EventID {
		t.Fatalf("backpressure blocked the other lane: found=%v err=%v", found, err)
	}
	if got, found, err := outbox.Next(ctx, LifecycleLane, now.Add(time.Minute)); err != nil || !found || got.EventID != head.EventID {
		t.Fatalf("head lost its original position: found=%v err=%v", found, err)
	}
	var after string
	if err := outbox.DB.QueryRow("SELECT payload FROM outbox WHERE id=?", head.EventID.String()).Scan(&after); err != nil || before != after {
		t.Fatalf("backpressure migration changed evidence bytes: %v", err)
	}
	stats, err := outbox.Stats(ctx)
	if err != nil || stats.Lifecycle != 2 || stats.Ordinary != 1 || stats.CapacityPerLane != 10 || stats.LifecycleRemaining != 8 || stats.OrdinaryRemaining != 9 || stats.LaneRetries[LifecycleLane].Status != 503 {
		t.Fatalf("backpressure diagnostics missing: %+v %v", stats, err)
	}
}

func TestBackpressureWithoutHeaderUsesBoundedPersistentBackoff(t *testing.T) {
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
	now := time.Now()
	for index, want := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 32 * time.Second, 64 * time.Second, 128 * time.Second, 256 * time.Second, 5 * time.Minute, 5 * time.Minute} {
		if err := outbox.RetryLater(ctx, observation.EventID.String(), 429, 0, now); err != nil {
			t.Fatal(err)
		}
		if _, found, err := outbox.Next(ctx, OrdinaryLane, now.Add(want-time.Millisecond)); err != nil || found {
			t.Fatalf("attempt %d retried before %v: found=%v err=%v", index, want, found, err)
		}
		if _, found, err := outbox.Next(ctx, OrdinaryLane, now.Add(want)); err != nil || !found {
			t.Fatalf("attempt %d did not recover at %v: found=%v err=%v", index, want, found, err)
		}
		now = now.Add(want)
	}
	if err := outbox.RetryLater(ctx, observation.EventID.String(), 401, time.Minute, now); err == nil {
		t.Fatal("credential failure was treated as throttle")
	}
}
