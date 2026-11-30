package delivery

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestPropertyPutIsIdempotentAndRespectsCapacity(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	outbox, err := OpenOutbox(ctx, filepath.Join(t.TempDir(), "outbox.db"), 10)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = outbox.Close() })
	first := testObservation(0)
	first.Evidence = "original-payload"
	if err := outbox.Put(ctx, first); err != nil {
		t.Fatal(err)
	}
	duplicate := first
	duplicate.Evidence = "mutated-payload"
	if err := outbox.Put(ctx, duplicate); err != nil {
		t.Fatal(err)
	}
	got, found, err := outbox.Next(ctx, OrdinaryLane, time.Now())
	if err != nil || !found || got.Evidence != "original-payload" {
		t.Fatalf("duplicate Put replaced the retained payload: found=%v evidence=%q err=%v", found, got.Evidence, err)
	}
	for i := 1; i < 10; i++ {
		if err := outbox.Put(ctx, testObservation(i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := outbox.Put(ctx, testObservation(99)); err != ErrQueueFull {
		t.Fatalf("capacity: %v", err)
	}
	if err := outbox.Put(ctx, first); err != nil {
		t.Fatalf("exact retry at capacity: %v", err)
	}
	if err := outbox.RetryLater(ctx, first.EventID.String(), 503, time.Second, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, found, err := outbox.Next(ctx, OrdinaryLane, time.Now()); err != nil || found {
		t.Fatalf("429/503 retry must gate the whole lane: found=%v err=%v", found, err)
	}
	pending, err := outbox.Pending(ctx)
	if err != nil || pending != 10 {
		t.Fatalf("retry changed occupancy: pending=%d err=%v", pending, err)
	}
	released, found, err := outbox.Next(ctx, OrdinaryLane, time.Now().Add(2*time.Second))
	if err != nil || !found || released.EventID != first.EventID || released.Evidence != "original-payload" {
		t.Fatalf("retry mutated or reordered the head: %+v found=%v err=%v", released, found, err)
	}
}

func TestPropertyRetryLaterNeverRewritesPayload(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	outbox, err := OpenOutbox(ctx, filepath.Join(t.TempDir(), "outbox.db"), 10)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = outbox.Close() })
	item := testObservation(0)
	item.Evidence = "immutable"
	if err := outbox.Put(ctx, item); err != nil {
		t.Fatal(err)
	}
	if err := outbox.RetryLater(ctx, item.EventID.String(), 429, 2*time.Second, time.Now()); err != nil {
		t.Fatal(err)
	}
	got, found, err := outbox.Next(ctx, OrdinaryLane, time.Now().Add(3*time.Second))
	if err != nil || !found || got.Evidence != "immutable" || got.EventID != item.EventID {
		t.Fatalf("retry mutated identity or payload: %+v found=%v err=%v", got, found, err)
	}
}
