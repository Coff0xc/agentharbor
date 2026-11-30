package app

import (
	"context"
	"encoding/json"
	"net"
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
	"github.com/Coff0xc/agentharbor/internal/fernet"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/sensor"

	"golang.org/x/crypto/ssh"
)

func TestTerminalShutdownDrainsLifecycleOrKeepsDurableRetry(t *testing.T) {
	for _, failDrain := range []bool{false, true} {
		name := "drained"
		if failDrain {
			name = "queued"
		}
		t.Run(name, func(t *testing.T) {
			var reject atomic.Bool
			var interactionAttempts atomic.Int32
			var mu sync.Mutex
			closedCount := 0
			hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/internal/v1/heartbeat":
					_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
				case "/internal/v1/policy":
					_ = json.NewEncoder(w).Encode(model.Policy{Version: 1, Mode: "observe"})
				case "/internal/v1/directives":
					_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{}})
				case "/internal/v1/interact":
					interactionAttempts.Add(1)
					if reject.Load() {
						w.Header().Set("Retry-After", "60")
						w.WriteHeader(http.StatusTooManyRequests)
						return
					}
					var observation model.Observation
					if err := json.NewDecoder(r.Body).Decode(&observation); err != nil {
						t.Error(err)
						w.WriteHeader(422)
						return
					}
					if observation.Lifecycle != nil && observation.Lifecycle.Stage == "closed" {
						if observation.Lifecycle.Reason != "server_shutdown" {
							t.Errorf("shutdown reason: %+v", observation.Lifecycle)
						}
						mu.Lock()
						closedCount++
						mu.Unlock()
					}
					_ = json.NewEncoder(w).Encode(model.Reply{Status: 200, MediaType: "text/plain", Source: "rules"})
				default:
					http.NotFound(w, r)
				}
			}))
			defer hub.Close()
			cfg := config.Defaults()
			cfg.StateDir = t.TempDir()
			cfg.ControlURL = hub.URL
			cfg.SensorID, cfg.SensorToken, cfg.PrivacyKey = "shutdown-ssh", strings.Repeat("s", 48), strings.Repeat("p", 48)
			var err error
			cfg.EvidenceKey, err = fernet.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			address := listener.Addr().String()
			listener.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- serveTerminal(ctx, cfg, address) }()
			finished := false
			defer func() {
				cancel()
				if !finished {
					select {
					case <-done:
					case <-time.After(8 * time.Second):
						t.Error("terminal cleanup did not finish")
					}
				}
			}()
			deadline := time.Now().Add(5 * time.Second)
			for {
				if _, err := os.Stat(filepath.Join(cfg.StateDir, "terminal-health.json")); err == nil {
					break
				}
				select {
				case err := <-done:
					t.Fatalf("terminal exited before ready: %v", err)
				default:
				}
				if time.Now().After(deadline) {
					t.Fatal("terminal did not synchronize before login")
				}
				time.Sleep(10 * time.Millisecond)
			}
			var client *ssh.Client
			for {
				client, err = ssh.Dial("tcp", address, &ssh.ClientConfig{User: "root", Auth: []ssh.AuthMethod{ssh.Password("synthetic-shutdown")}, HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 3 * time.Second})
				if err == nil {
					break
				}
				if networkError, ok := err.(*net.OpError); !ok || networkError.Op != "dial" || time.Now().After(deadline) {
					t.Fatal(err)
				}
				time.Sleep(10 * time.Millisecond)
			}
			defer client.Close()
			session, err := client.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			if output, err := session.CombinedOutput("whoami"); err != nil || string(output) != "root\n" {
				t.Fatalf("command before shutdown: %q %v", output, err)
			}
			session.Close()
			reject.Store(failDrain)
			cancel()
			select {
			case err := <-done:
				finished = true
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(8 * time.Second):
				t.Fatal("terminal shutdown did not finish")
			}
			outbox, err := delivery.OpenOutbox(context.Background(), filepath.Join(cfg.StateDir, "terminal-outbox.db"), cfg.SpoolLimit)
			if err != nil {
				t.Fatal(err)
			}
			batch, err := outbox.Batch(context.Background())
			outbox.Close()
			if err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			closed := closedCount
			mu.Unlock()
			if !failDrain && (len(batch) != 0 || closed != 1) {
				t.Fatalf("final closed phase was not drained: pending=%d closed=%d", len(batch), closed)
			}
			if failDrain {
				queuedClosed := 0
				for _, observation := range batch {
					if observation.Lifecycle == nil {
						t.Fatal("ordinary observation was not acknowledged before shutdown")
					}
					if observation.Lifecycle.Stage == "closed" {
						queuedClosed++
					}
				}
				if queuedClosed != 1 || closed != 0 {
					t.Fatalf("failed drain did not preserve closed phase: pending=%d queued_closed=%d closed=%d", len(batch), queuedClosed, closed)
				}
				reject.Store(false)
				runtime, err := sensor.NewTerminal(context.Background(), cfg)
				if err != nil {
					t.Fatal(err)
				}
				defer runtime.Close()
				stats, err := runtime.Outbox.Stats(context.Background())
				if err != nil || stats.LaneRetries[delivery.LifecycleLane].Status != http.StatusTooManyRequests ||
					stats.LaneRetries[delivery.LifecycleLane].RetryAt <= model.Epoch(time.Now()) {
					t.Fatalf("shutdown backpressure did not survive restart: stats=%+v err=%v", stats, err)
				}
				beforeRetry := interactionAttempts.Load()
				if err := runtime.Synchronize(context.Background()); err != nil {
					t.Fatal(err)
				}
				pending, err := runtime.Outbox.Pending(context.Background())
				mu.Lock()
				closed = closedCount
				mu.Unlock()
				if err != nil || pending != len(batch) || closed != 0 || interactionAttempts.Load() != beforeRetry {
					t.Fatalf("restart bypassed Retry-After or changed evidence: pending=%d want=%d closed=%d requests=%d err=%v",
						pending, len(batch), closed, interactionAttempts.Load()-beforeRetry, err)
				}
				retained, err := runtime.Outbox.Batch(context.Background())
				if err != nil || len(retained) != len(batch) {
					t.Fatalf("shutdown evidence changed while waiting: count=%d err=%v", len(retained), err)
				}
				for index, observation := range retained {
					if observation.EventID != batch[index].EventID || observation.Evidence != batch[index].Evidence {
						t.Fatalf("restart changed event identity, ciphertext, or order at %d", index)
					}
				}
				// Simulate the persisted deadline elapsing without a one-minute
				// sleep. The event payload, ID, and FIFO insertion time are intact.
				if _, err := runtime.Outbox.DB.ExecContext(context.Background(),
					"UPDATE outbox SET available_at=? WHERE lane=? AND blocks_lane=1",
					model.Epoch(time.Now().Add(-time.Second)), delivery.LifecycleLane); err != nil {
					t.Fatal(err)
				}
				if err := runtime.Synchronize(context.Background()); err != nil {
					t.Fatal(err)
				}
				pending, err = runtime.Outbox.Pending(context.Background())
				mu.Lock()
				closed = closedCount
				mu.Unlock()
				if err != nil || pending != 0 || closed != 1 {
					t.Fatalf("restart lost durable shutdown phase: pending=%d closed=%d err=%v", pending, closed, err)
				}
			}
		})
	}
}
