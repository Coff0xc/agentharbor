package sensor

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/config"
	"github.com/Coff0xc/agentharbor/internal/delivery"
	"github.com/Coff0xc/agentharbor/internal/evidence"
	"github.com/Coff0xc/agentharbor/internal/fernet"
	"github.com/Coff0xc/agentharbor/internal/model"

	"github.com/google/uuid"
)

func TestSSHLifecycleDurableQueueReopenThrottledRecoveryAndCapacity(t *testing.T) {
	ctx := context.Background()
	var interactions atomic.Int32
	var quota atomic.Int32
	var latestPending atomic.Int32
	var phaseIDs sync.Map
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/internal/v1/heartbeat":
			var input heartbeatInput
			if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusUnprocessableEntity)
				return
			}
			latestPending.Store(int32(input.Pending))
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
		case "/internal/v1/policy":
			_ = json.NewEncoder(w).Encode(model.Policy{Version: 3, Mode: "observe"})
		case "/internal/v1/directives":
			_ = json.NewEncoder(w).Encode(directiveEnvelope{Items: []Directive{}})
		case "/internal/v1/interact":
			interactions.Add(1)
			if quota.Add(-1) < 0 {
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			var observation model.Observation
			if err := json.NewDecoder(r.Body).Decode(&observation); err != nil || observation.Validate() != nil || observation.Lifecycle == nil {
				t.Error("invalid lifecycle replay")
				w.WriteHeader(http.StatusUnprocessableEntity)
				return
			}
			if _, duplicate := phaseIDs.LoadOrStore(observation.EventID.String(), true); duplicate {
				t.Error("duplicate phase replay")
			}
			_ = json.NewEncoder(w).Encode(model.Reply{Status: 200, MediaType: "text/plain", Source: "rules"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer hub.Close()
	cfg := config.Defaults()
	cfg.StateDir, cfg.ControlURL, cfg.SensorID = t.TempDir(), hub.URL, "edge-01-ssh"
	cfg.SensorToken, cfg.PrivacyKey, cfg.SpoolLimit = strings.Repeat("s", 48), strings.Repeat("p", 48), 10
	var err error
	cfg.EvidenceKey, err = fernet.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := NewTerminal(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	phase := model.SSHLifecycle{ConnectionID: uuid.NewString(), Stage: "connected"}
	for index := 0; index < cfg.SpoolLimit; index++ {
		if err := runtime.QueueSSHLifecycle(ctx, "198.51.100.70", strings.Repeat("a", 64), phase); err != nil {
			t.Fatal(err)
		}
	}
	if interactions.Load() != 0 {
		t.Fatal("local lifecycle capture made a synchronous network request")
	}
	if err := runtime.QueueSSHLifecycle(ctx, "198.51.100.70", strings.Repeat("a", 64), phase); err != delivery.ErrQueueFull {
		t.Fatalf("capacity not enforced: %v", err)
	}
	if runtime.MetricsSnapshot().Errors != 1 {
		t.Fatal("queue capture failure not observable")
	}
	if err := runtime.Close(); err != nil {
		t.Fatal(err)
	}
	runtime, err = NewTerminal(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	// Disabling new capture preserves phases queued by an enabled runtime.
	runtime.Config.SSHLifecycle = false
	if err := runtime.QueueSSHLifecycle(ctx, "198.51.100.71", strings.Repeat("b", 64), phase); err != nil {
		t.Fatal(err)
	}
	queued, err := runtime.Outbox.Batch(ctx)
	if err != nil || len(queued) != cfg.SpoolLimit {
		t.Fatalf("outbox reopen: count=%d err=%v", len(queued), err)
	}
	for _, observation := range queued {
		opened, err := evidence.Open(cfg.EvidenceKey, observation.Evidence)
		fingerprint, _ := observation.Lifecycle.Fingerprint()
		if err != nil || opened.PeerIP != "198.51.100.70" || opened.InputSHA256 != fingerprint || strings.Contains(observation.Evidence, "198.51.100.70") {
			t.Fatalf("encrypted evidence binding failed: %v", err)
		}
	}
	runtime.seen = time.Now().Add(-time.Hour)
	if err := runtime.Synchronize(ctx); err == nil {
		t.Fatal("429 replay was silently successful")
	}
	policy, fresh := runtime.Policy()
	if !fresh || policy.Mode != "observe" || policy.Version != 3 || runtime.Paused() {
		t.Fatalf("throttled evidence blocked policy refresh: policy=%+v fresh=%v", policy, fresh)
	}
	raw, err := os.ReadFile(filepath.Join(cfg.StateDir, "terminal-health.json"))
	if err != nil {
		t.Fatal(err)
	}
	var health terminalHealth
	if err := json.Unmarshal(raw, &health); err != nil || health.Pending != cfg.SpoolLimit {
		t.Fatalf("failed flush health lost pending count: %+v %v", health, err)
	}
	quota.Store(3)
	beforeRetry := interactions.Load()
	if err := runtime.Synchronize(ctx); err != nil || interactions.Load() != beforeRetry {
		t.Fatalf("persisted throttle was bypassed before its deadline: requests=%d err=%v", interactions.Load()-beforeRetry, err)
	}
	runtime.now = func() time.Time { return time.Now().Add(2 * time.Second) }
	if err := runtime.Synchronize(ctx); err == nil {
		t.Fatal("partial 429 flush was silently successful")
	}
	if pending, err := runtime.Outbox.Pending(ctx); err != nil || pending != 7 || latestPending.Load() != 7 {
		t.Fatalf("partial flush heartbeat disagrees with durable queue: pending=%d heartbeat=%d err=%v", pending, latestPending.Load(), err)
	}
	if policy, fresh := runtime.Policy(); !fresh || policy.Mode != "observe" {
		t.Fatal("partial replay blocked control-state refresh")
	}
	quota.Store(100)
	runtime.now = func() time.Time { return time.Now().Add(4 * time.Second) }
	if err := runtime.Synchronize(ctx); err != nil {
		t.Fatal(err)
	}
	phaseCount := 0
	phaseIDs.Range(func(_, _ any) bool { phaseCount++; return true })
	if pending, err := runtime.Outbox.Pending(ctx); err != nil || pending != 0 || phaseCount != cfg.SpoolLimit || latestPending.Load() != 0 {
		t.Fatalf("durable phase replay: pending=%d ids=%d heartbeat=%d err=%v", pending, phaseCount, latestPending.Load(), err)
	}
	raw, err = os.ReadFile(filepath.Join(cfg.StateDir, "terminal-health.json"))
	if err != nil || json.Unmarshal(raw, &health) != nil || health.Pending != 0 {
		t.Fatalf("post-flush health retained stale pending count: %+v %v", health, err)
	}
	runtime.Config.SSHLifecycle = true
	if err := runtime.QueueSSHLifecycle(ctx, "198.51.100.70", strings.Repeat("a", 64), phase); err != nil {
		t.Fatalf("queue capacity did not recover: %v", err)
	}
}
