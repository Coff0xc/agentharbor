package sensor

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/config"
	"github.com/Coff0xc/agentharbor/internal/delivery"
	"github.com/Coff0xc/agentharbor/internal/fernet"
	"github.com/Coff0xc/agentharbor/internal/model"

	"github.com/google/uuid"
)

func replayRuntime(t *testing.T, interact http.HandlerFunc) *Runtime {
	t.Helper()
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/internal/v1/interact":
			interact(w, r)
		case "/internal/v1/heartbeat":
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
		case "/internal/v1/policy":
			_ = json.NewEncoder(w).Encode(model.Policy{Version: 1, Mode: "observe"})
		case "/internal/v1/directives":
			_ = json.NewEncoder(w).Encode(directiveEnvelope{Items: []Directive{}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(hub.Close)
	cfg := config.Defaults()
	cfg.StateDir, cfg.ControlURL, cfg.SensorID = t.TempDir(), hub.URL, "replay-ssh"
	cfg.SensorToken, cfg.PrivacyKey = strings.Repeat("s", 48), strings.Repeat("p", 48)
	var err error
	cfg.EvidenceKey, err = fernet.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := NewTerminal(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runtime.Close() })
	return runtime
}

func replayObservation(runtime *Runtime, lifecycle bool) model.Observation {
	observation := runtime.Observation("192.0.2.10", strings.Repeat("a", 64), "ssh", "help", nil, "SSH", "")
	if lifecycle {
		observation.Target = "ssh_connection"
		observation.Lifecycle = &model.SSHLifecycle{ConnectionID: uuid.NewString(), Stage: "connected"}
	}
	return observation
}

func acceptReplay(w http.ResponseWriter, _ *http.Request) {
	_ = json.NewEncoder(w).Encode(model.Reply{Status: 200, MediaType: "text/plain", Source: "rules"})
}

func TestLifecycleCapacityDoesNotBlockOrdinaryDelivery(t *testing.T) {
	runtime := replayRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		var observation model.Observation
		if err := json.NewDecoder(r.Body).Decode(&observation); err != nil {
			t.Error(err)
			w.WriteHeader(422)
			return
		}
		if observation.Lifecycle != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		acceptReplay(w, r)
	})
	ctx := context.Background()
	if err := runtime.Outbox.Put(ctx, replayObservation(runtime, true)); err != nil {
		t.Fatal(err)
	}
	if err := runtime.Synchronize(ctx); err == nil {
		t.Fatal("capacity rejection was not reported")
	}
	if _, err := runtime.Deliver(ctx, replayObservation(runtime, false)); err != nil {
		t.Fatalf("lifecycle capacity blocked command delivery: %v", err)
	}
	if pending, err := runtime.Outbox.Pending(ctx); err != nil || pending != 1 {
		t.Fatalf("capacity rejected evidence was lost: pending=%d err=%v", pending, err)
	}
}

func TestBackpressurePersistsWithoutWaitingForErrorBody(t *testing.T) {
	runtime := replayRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusServiceUnavailable)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	observation := replayObservation(runtime, false)
	if _, err := runtime.Deliver(ctx, observation); err == nil {
		t.Fatal("backpressure was not reported")
	}
	stats, err := runtime.Outbox.Stats(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	retry := stats.LaneRetries[delivery.OrdinaryLane]
	if stats.Ordinary != 1 || retry.Status != 503 || retry.Attempts != 1 || retry.RetryAt < model.Epoch(time.Now().Add(50*time.Second)) {
		t.Fatalf("slow error body prevented durable retry state: %+v", stats)
	}
}

func TestBackpressurePersistsAcrossRuntimeRestartAndResumesInOrder(t *testing.T) {
	for _, status := range []int{429, 503} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var recovered atomic.Bool
			var lifecycleAttempts, ordinaryAccepted atomic.Int32
			var received []uuid.UUID
			runtime := replayRuntime(t, func(w http.ResponseWriter, r *http.Request) {
				var observation model.Observation
				if err := json.NewDecoder(r.Body).Decode(&observation); err != nil {
					t.Error(err)
					w.WriteHeader(422)
					return
				}
				if observation.Lifecycle != nil {
					lifecycleAttempts.Add(1)
					if !recovered.Load() {
						w.Header().Set("Retry-After", "60")
						w.WriteHeader(status)
						return
					}
					received = append(received, observation.EventID)
				} else {
					ordinaryAccepted.Add(1)
				}
				acceptReplay(w, r)
			})
			ctx := context.Background()
			now := time.Now()
			runtime.now = func() time.Time { return now }
			var want []uuid.UUID
			for index := 0; index < 3; index++ {
				observation := replayObservation(runtime, true)
				want = append(want, observation.EventID)
				if err := runtime.Outbox.Put(ctx, observation); err != nil {
					t.Fatal(err)
				}
				if _, err := runtime.Outbox.DB.Exec("UPDATE outbox SET created=? WHERE id=?", index, observation.EventID.String()); err != nil {
					t.Fatal(err)
				}
			}
			for index := 0; index < 12; index++ {
				if err := runtime.Outbox.Put(ctx, replayObservation(runtime, false)); err != nil {
					t.Fatal(err)
				}
			}
			if err := runtime.Synchronize(ctx); err == nil {
				t.Fatal("backpressure not reported")
			}
			if lifecycleAttempts.Load() != 1 || ordinaryAccepted.Load() != 12 {
				t.Fatalf("lane isolation failed: lifecycle=%d ordinary=%d", lifecycleAttempts.Load(), ordinaryAccepted.Load())
			}
			cfg := runtime.Config
			if err := runtime.Close(); err != nil {
				t.Fatal(err)
			}
			var err error
			runtime, err = NewTerminal(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = runtime.Close() })
			runtime.now = func() time.Time { return now.Add(59 * time.Second) }
			recovered.Store(true)
			for index := 0; index < 3; index++ {
				if _, err := runtime.Deliver(ctx, replayObservation(runtime, false)); err != nil {
					t.Fatalf("ordinary delivery blocked after restart: %v", err)
				}
				if err := runtime.Synchronize(ctx); err != nil {
					t.Fatal(err)
				}
			}
			if lifecycleAttempts.Load() != 1 {
				t.Fatalf("restart/fresh traffic bypassed delay: %d attempts", lifecycleAttempts.Load())
			}
			runtime.now = func() time.Time { return now.Add(time.Minute) }
			if err := runtime.Synchronize(ctx); err != nil {
				t.Fatal(err)
			}
			if len(received) != len(want) {
				t.Fatalf("recovered lifecycle count: got=%d want=%d", len(received), len(want))
			}
			for index, id := range want {
				if received[index] != id {
					t.Fatalf("recovered FIFO changed at %d", index)
				}
			}
			if pending, err := runtime.Outbox.Pending(ctx); err != nil || pending != 0 {
				t.Fatalf("recovered backlog remains: %d %v", pending, err)
			}
		})
	}
}

func TestDeliverPersistsBeforeCancellableReplayWait(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var first atomic.Bool
	runtime := replayRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		if first.CompareAndSwap(false, true) {
			close(entered)
			<-release
		}
		acceptReplay(w, r)
	})
	firstDone := make(chan error, 1)
	defer func() {
		close(release)
		<-firstDone
	}()
	go func() {
		_, err := runtime.Deliver(context.Background(), replayObservation(runtime, false))
		firstDone <- err
	}()
	<-entered
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	secondDone := make(chan error, 1)
	go func() { _, err := runtime.Deliver(ctx, replayObservation(runtime, false)); secondDone <- err }()
	select {
	case err := <-secondDone:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("waiting delivery returned %v", err)
		}
	case <-time.After(300 * time.Millisecond):
		t.Error("replay ownership wait ignored context cancellation")
	}
	if pending, err := runtime.Outbox.Pending(context.Background()); err != nil || pending != 2 {
		t.Errorf("waiting input was not persisted: pending=%d err=%v", pending, err)
	}
}

func TestPayloadRejectionsAreRetainedWithoutBlockingFollowingEvidence(t *testing.T) {
	for _, status := range []int{400, 409, 422} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var rejected uuid.UUID
			var recovered atomic.Bool
			runtime := replayRuntime(t, func(w http.ResponseWriter, r *http.Request) {
				var observation model.Observation
				if err := json.NewDecoder(r.Body).Decode(&observation); err != nil {
					t.Error(err)
					return
				}
				if observation.EventID == rejected && !recovered.Load() {
					w.WriteHeader(status)
					return
				}
				acceptReplay(w, r)
			})
			ctx := context.Background()
			bad := replayObservation(runtime, false)
			rejected = bad.EventID
			if err := runtime.Outbox.Put(ctx, bad); err != nil {
				t.Fatal(err)
			}
			if _, err := runtime.Outbox.DB.Exec("UPDATE outbox SET created=1 WHERE id=?", rejected.String()); err != nil {
				t.Fatal(err)
			}
			var before string
			if err := runtime.Outbox.DB.QueryRow("SELECT payload FROM outbox WHERE id=?", rejected.String()).Scan(&before); err != nil {
				t.Fatal(err)
			}
			if _, err := runtime.Deliver(ctx, replayObservation(runtime, false)); err != nil {
				t.Fatalf("following evidence blocked by rejected payload: %v", err)
			}
			stats, err := runtime.Outbox.Stats(ctx)
			if err != nil || stats.Ordinary != 1 || stats.Deferred != 1 || stats.DeferredByStatus[status] != 1 {
				t.Fatalf("rejected evidence not retained or observable: %+v %v", stats, err)
			}
			var after string
			if err := runtime.Outbox.DB.QueryRow("SELECT payload FROM outbox WHERE id=?", rejected.String()).Scan(&after); err != nil || before != after {
				t.Fatalf("deferral changed original evidence: %v", err)
			}
			recovered.Store(true)
			runtime.now = func() time.Time { return time.Now().Add(2 * time.Minute) }
			if err := runtime.Synchronize(ctx); err != nil {
				t.Fatal(err)
			}
			if pending, err := runtime.Outbox.Pending(ctx); err != nil || pending != 0 {
				t.Fatalf("recovered deferred evidence not replayed: %d %v", pending, err)
			}
		})
	}
}

func TestCredentialRejectionsKeepFIFOAndNeverBecomeInvalidPayloads(t *testing.T) {
	for _, status := range []int{401, 403} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var recovered atomic.Bool
			runtime := replayRuntime(t, func(w http.ResponseWriter, r *http.Request) {
				if !recovered.Load() {
					w.WriteHeader(status)
					return
				}
				acceptReplay(w, r)
			})
			ctx := context.Background()
			for index := 0; index < 2; index++ {
				if err := runtime.Outbox.Put(ctx, replayObservation(runtime, false)); err != nil {
					t.Fatal(err)
				}
			}
			if err := runtime.Synchronize(ctx); err == nil {
				t.Fatal("recoverable failure was not reported")
			}
			stats, err := runtime.Outbox.Stats(ctx)
			if err != nil || stats.Ordinary != 2 || stats.Deferred != 0 || stats.RetryAttempts != 0 {
				t.Fatalf("recoverable evidence was lost or deferred: %+v %v", stats, err)
			}
			recovered.Store(true)
			if err := runtime.Synchronize(ctx); err != nil {
				t.Fatal(err)
			}
			if pending, err := runtime.Outbox.Pending(ctx); err != nil || pending != 0 {
				t.Fatalf("recovered records not replayed: %d %v", pending, err)
			}
		})
	}
}

func TestSynchronizationReservesLifecycleProgressAndPreservesOrdinaryOrder(t *testing.T) {
	var ordinaryIDs, received []uuid.UUID
	var lifecycle int
	runtime := replayRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		var observation model.Observation
		if err := json.NewDecoder(r.Body).Decode(&observation); err != nil {
			t.Error(err)
			return
		}
		if observation.Lifecycle != nil {
			lifecycle++
		} else {
			received = append(received, observation.EventID)
		}
		acceptReplay(w, r)
	})
	ctx := context.Background()
	for index := 0; index < 70; index++ {
		observation := replayObservation(runtime, false)
		if err := runtime.Outbox.Put(ctx, observation); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := runtime.Outbox.DB.Query("SELECT id FROM outbox WHERE lane=? ORDER BY created,id", delivery.OrdinaryLane)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ordinaryIDs = append(ordinaryIDs, uuid.MustParse(id))
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 20; index++ {
		if err := runtime.Outbox.Put(ctx, replayObservation(runtime, true)); err != nil {
			t.Fatal(err)
		}
	}
	if err := runtime.Synchronize(ctx); err != nil {
		t.Fatal(err)
	}
	if lifecycle == 0 || len(received) == 0 || lifecycle+len(received) > maxReplayAttempts {
		t.Fatalf("replay fairness or event budget failed: ordinary=%d lifecycle=%d", len(received), lifecycle)
	}
	for index, id := range received {
		if id != ordinaryIDs[index] {
			t.Fatalf("ordinary FIFO changed at event %d", index)
		}
	}
}

func TestSlowFirstReplayFinishesBeforeElapsedBudgetStopsNewWork(t *testing.T) {
	runtime := replayRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(replayStartBudget + 20*time.Millisecond)
		acceptReplay(w, r)
	})
	for index := 0; index < 2; index++ {
		if err := runtime.Outbox.Put(context.Background(), replayObservation(runtime, false)); err != nil {
			t.Fatal(err)
		}
	}
	if err := runtime.Synchronize(context.Background()); err != nil {
		t.Fatalf("elapsed replay budget canceled valid first request: %v", err)
	}
	if pending, err := runtime.Outbox.Pending(context.Background()); err != nil || pending != 1 {
		t.Fatalf("elapsed budget failed to stop new work: pending=%d err=%v", pending, err)
	}
}

func TestConcurrentSynchronizationReturnsOriginalCallerReply(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var first atomic.Bool
	runtime := replayRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		if first.CompareAndSwap(false, true) {
			close(entered)
			<-release
		}
		var observation model.Observation
		if err := json.NewDecoder(r.Body).Decode(&observation); err != nil {
			t.Error(err)
			return
		}
		_ = json.NewEncoder(w).Encode(model.Reply{Status: 200, Body: observation.EventID.String(), MediaType: "text/plain", Source: "rules"})
	})
	if err := runtime.Outbox.Put(context.Background(), replayObservation(runtime, false)); err != nil {
		t.Fatal(err)
	}
	syncDone := make(chan error, 1)
	go func() { syncDone <- runtime.Synchronize(context.Background()) }()
	<-entered
	observation := replayObservation(runtime, false)
	type result struct {
		reply model.Reply
		err   error
	}
	deliveryDone := make(chan result, 1)
	go func() {
		reply, err := runtime.Deliver(context.Background(), observation)
		deliveryDone <- result{reply, err}
	}()
	deadline := time.Now().Add(time.Second)
	for {
		stats, err := runtime.Outbox.Stats(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if stats.Ordinary == 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	close(release)
	if err := <-syncDone; err != nil {
		t.Fatal(err)
	}
	got := <-deliveryDone
	if got.err != nil || got.reply.Body != observation.EventID.String() {
		t.Fatalf("background replay lost waiting caller reply: %+v %v", got.reply, got.err)
	}
}

func TestCorruptStoredRecordIsRetainedAndDoesNotBlockNextEvidence(t *testing.T) {
	runtime := replayRuntime(t, acceptReplay)
	ctx := context.Background()
	bad := replayObservation(runtime, false)
	if err := runtime.Outbox.Put(ctx, bad); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.Outbox.DB.Exec("UPDATE outbox SET payload=? WHERE id=?", "{broken", bad.EventID.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.Deliver(ctx, replayObservation(runtime, false)); err != nil {
		t.Fatalf("corrupt retained input blocked following evidence: %v", err)
	}
	stats, err := runtime.Outbox.Stats(ctx)
	if err != nil || stats.DeferredByStatus[0] != 1 {
		t.Fatalf("corrupt record not retained with explicit reason: %+v %v", stats, err)
	}
	if err := runtime.Outbox.Defer(ctx, bad.EventID.String(), 503, time.Now()); err == nil {
		t.Fatal("transient capacity failure treated as invalid payload")
	}
	if _, _, err := runtime.Outbox.Next(ctx, delivery.LifecycleLane, time.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestInvalidLegacyEnvelopeIsRetainedWithoutBlockingOrdinaryEvidence(t *testing.T) {
	runtime := replayRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		var observation model.Observation
		if err := json.NewDecoder(r.Body).Decode(&observation); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		// Control, which owns the retired keys, authenticates the envelope.
		if observation.Evidence == "synthetic_invalid_fernet_token" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		acceptReplay(w, r)
	})
	ctx := context.Background()
	bad := replayObservation(runtime, false)
	bad.Respond, bad.Evidence = true, "synthetic_invalid_fernet_token"
	if err := runtime.Outbox.Put(ctx, bad); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.Deliver(ctx, replayObservation(runtime, false)); err != nil {
		t.Fatalf("invalid legacy envelope blocked ordinary evidence: %v", err)
	}
	stats, err := runtime.Outbox.Stats(ctx)
	if err != nil || stats.DeferredByStatus[400] != 1 {
		t.Fatalf("invalid ciphertext not retained: %+v %v", stats, err)
	}
}

func TestReplayFailureKeepsControlRefreshAtNormalInterval(t *testing.T) {
	runtime := replayRuntime(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	runtime.interval = 50 * time.Millisecond
	if err := runtime.Outbox.Put(context.Background(), replayObservation(runtime, true)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := runtime.Start(ctx)
	defer func() { cancel(); <-done }()
	deadline := time.Now().Add(2 * time.Second)
	for runtime.controlRefreshes.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("initial control refresh did not complete")
		}
		time.Sleep(time.Millisecond)
	}
	// A healthy control refresh followed by failed replay still observes the
	// configured interval. The timeout is below nextDelay's 1s floor so a
	// backoff bug cannot hide inside a long wait.
	half := time.Now().Add(runtime.syncInterval() / 2)
	for time.Now().Before(half) {
		if runtime.controlRefreshes.Load() != 1 {
			t.Fatalf("replay failure changed successful control refresh cadence: %d refreshes", runtime.controlRefreshes.Load())
		}
		time.Sleep(time.Millisecond)
	}
	deadline = time.Now().Add(200 * time.Millisecond)
	for runtime.controlRefreshes.Load() < 2 {
		if time.Now().After(deadline) {
			t.Fatal("failed replay delayed a successful control refresh beyond its normal interval")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestSynchronizationBoundsReplayAttempts(t *testing.T) {
	var attempts atomic.Int32
	runtime := replayRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		acceptReplay(w, r)
	})
	for index := 0; index < 60; index++ {
		if err := runtime.Outbox.Put(context.Background(), replayObservation(runtime, false)); err != nil {
			t.Fatal(err)
		}
	}
	if err := runtime.Synchronize(context.Background()); err != nil {
		t.Fatal(err)
	}
	if attempts.Load() > 50 {
		t.Fatalf("one cycle replayed %d events, exceeding its budget", attempts.Load())
	}
	if pending, err := runtime.Outbox.Pending(context.Background()); err != nil || pending == 0 {
		t.Fatalf("bounded cycle drained entire backlog: pending=%d err=%v", pending, err)
	}
}
