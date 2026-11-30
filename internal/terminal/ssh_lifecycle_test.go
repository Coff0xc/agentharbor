package terminal

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/config"
	"github.com/Coff0xc/agentharbor/internal/control"
	"github.com/Coff0xc/agentharbor/internal/evidence"
	"github.com/Coff0xc/agentharbor/internal/fernet"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/nodes"
	"github.com/Coff0xc/agentharbor/internal/privacy"
	"github.com/Coff0xc/agentharbor/internal/sensor"
	"github.com/Coff0xc/agentharbor/internal/store"

	"golang.org/x/crypto/ssh"
)

func TestSSHLifecycleRealTCPAndSSHCloseReasons(t *testing.T) {
	for _, reason := range []string{"paused", "blocked", "capacity", "handshake_failed", "handshake_timeout", "authentication_failed", "authentication_incomplete", "client_closed", "idle_timeout", "lifetime_timeout", "server_shutdown"} {
		t.Run(reason, func(t *testing.T) {
			ctx := context.Background()
			captured := &capturedControl{}
			cfg := config.Defaults()
			cfg.StateDir, cfg.SensorID = t.TempDir(), "lifecycle-ssh"
			cfg.SensorToken, cfg.PrivacyKey = strings.Repeat("s", 48), strings.Repeat("p", 48)
			cfg.RequestsPerMinute, cfg.SSHConnections = 10000, 1
			cfg.SSHIdleSeconds, cfg.SSHSessionSeconds = 10, 10
			if reason == "idle_timeout" {
				cfg.SSHIdleSeconds = 1
			}
			if reason == "lifetime_timeout" {
				cfg.SSHSessionSeconds = 1
			}
			key, err := fernet.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			cfg.EvidenceKey = key
			hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if reason == "blocked" && r.URL.Path == "/internal/v1/directives" {
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"items": []sensor.Directive{{SensorID: cfg.SensorID, PeerRef: privacy.Digest(cfg.PrivacyKey, "127.0.0.1", 24), ExpiresAt: model.Epoch(time.Now().Add(time.Hour))}}, "server_time": model.Epoch(time.Now())})
					return
				}
				captured.ServeHTTP(w, r)
			}))
			defer hub.Close()
			cfg.ControlURL = hub.URL
			runtime, err := sensor.NewTerminal(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer runtime.Close()
			if reason != "paused" {
				if err := runtime.Synchronize(ctx); err != nil {
					t.Fatal(err)
				}
			}
			server, err := NewServer(runtime)
			if err != nil {
				t.Fatal(err)
			}
			address, err := server.Listen("127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			serveCtx, cancel := context.WithCancel(ctx)
			done := make(chan error, 1)
			go func() { done <- server.Serve(serveCtx, address.String()) }()
			defer func() {
				cancel()
				if err := <-done; err != nil {
					t.Errorf("serve: %v", err)
				}
			}()
			shutdown := func() {
				stopCtx, stop := context.WithTimeout(ctx, 5*time.Second)
				defer stop()
				if err := server.Shutdown(stopCtx); err != nil {
					t.Fatal(err)
				}
			}
			dialRaw := func() net.Conn {
				conn, err := net.DialTimeout("tcp", address.String(), time.Second)
				if err != nil {
					t.Fatal(err)
				}
				if err := conn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
					t.Fatal(err)
				}
				return conn
			}
			switch reason {
			case "paused", "blocked":
				conn := dialRaw()
				var b [1]byte
				if _, err := conn.Read(b[:]); err != io.EOF {
					t.Fatalf("rejected connection received banner or hung: %v", err)
				}
				conn.Close()
			case "capacity":
				held := dialRaw()
				if _, err := bufio.NewReader(held).ReadString('\n'); err != nil {
					t.Fatal(err)
				}
				conn := dialRaw()
				var b [1]byte
				if _, err := conn.Read(b[:]); err != io.EOF {
					t.Fatalf("over-capacity connection accepted: %v", err)
				}
				conn.Close()
				held.Close()
			case "handshake_failed":
				conn := dialRaw()
				if _, err := bufio.NewReader(conn).ReadString('\n'); err != nil {
					t.Fatal(err)
				}
				_, _ = io.WriteString(conn, "invalid SSH peer\n")
				conn.Close()
			case "handshake_timeout":
				conn := dialRaw()
				if _, err := bufio.NewReader(conn).ReadString('\n'); err != nil {
					t.Fatal(err)
				}
				// The real listener is retained; shortening its socket deadline avoids a 20-second test delay.
				server.conns.Range(func(raw, _ any) bool {
					if err := raw.(net.Conn).SetDeadline(time.Now().Add(30 * time.Millisecond)); err != nil {
						t.Error(err)
					}
					return true
				})
				var b [1]byte
				if _, err := conn.Read(b[:]); err != io.EOF {
					t.Fatalf("handshake deadline: %v", err)
				}
				conn.Close()
			case "server_shutdown":
				conn := dialRaw()
				if _, err := bufio.NewReader(conn).ReadString('\n'); err != nil {
					t.Fatal(err)
				}
				shutdown()
				conn.Close()
			default:
				clientConfig := &ssh.ClientConfig{User: "root", Auth: []ssh.AuthMethod{ssh.Password("synthetic-lifecycle-password")}, HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 3 * time.Second}
				if reason == "authentication_failed" {
					clientConfig.User = "invalid"
				}
				if reason == "authentication_incomplete" {
					clientConfig.Auth = nil
				}
				client, err := ssh.Dial("tcp", address.String(), clientConfig)
				if reason == "authentication_failed" || reason == "authentication_incomplete" {
					if err == nil {
						client.Close()
						t.Fatal("authentication unexpectedly succeeded")
					}
				} else {
					if err != nil {
						t.Fatal(err)
					}
					if reason == "client_closed" {
						session, err := client.NewSession()
						if err != nil {
							t.Fatal(err)
						}
						output, err := session.CombinedOutput("whoami")
						if err != nil || string(output) != "root\n" {
							t.Fatalf("command: %q %v", output, err)
						}
						session.Close()
						client.Close()
					} else {
						closed := make(chan error, 1)
						go func() { closed <- client.Wait() }()
						select {
						case <-closed:
						case <-time.After(4 * time.Second):
							client.Close()
							t.Fatal("idle/lifetime monitor failed")
						}
						client.Close()
					}
				}
			}
			deadline := time.Now().Add(3 * time.Second)
			for runtime.MetricsSnapshot().Connections != 0 && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			shutdown()
			if err := runtime.Synchronize(ctx); err != nil {
				t.Fatal(err)
			}
			captured.mu.Lock()
			observations := append([]model.Observation(nil), captured.observations...)
			captured.mu.Unlock()
			phases := map[string]map[string]bool{}
			matched := false
			for _, observation := range observations {
				if observation.Lifecycle == nil {
					continue
				}
				phase := observation.Lifecycle
				if err := observation.Validate(); err != nil {
					t.Fatal(err)
				}
				if phases[phase.ConnectionID] == nil {
					phases[phase.ConnectionID] = map[string]bool{}
				}
				if phases[phase.ConnectionID][phase.Stage] {
					t.Fatalf("duplicate stage: %+v", phase)
				}
				phases[phase.ConnectionID][phase.Stage] = true
				opened, err := evidence.Open(key, observation.Evidence)
				fingerprint, _ := phase.Fingerprint()
				if err != nil || opened.InputSHA256 != fingerprint || opened.PeerIP != "127.0.0.1" || opened.Terminal != nil {
					t.Fatalf("phase evidence: %+v %v", phase, err)
				}
				if phase.Stage == "closed" && phase.Reason == reason {
					matched = true
					if reason == "client_closed" && (!phase.Authenticated || !phase.HandshakeComplete || phase.AuthAttempts != 1 || phase.Commands != 1) {
						t.Fatalf("authenticated counts wrong: %+v", phase)
					}
					if reason == "authentication_incomplete" && (!phase.HandshakeComplete || phase.Authenticated || phase.AuthAttempts != 0) {
						t.Fatalf("incomplete authentication: %+v", phase)
					}
					if reason == "authentication_failed" && (!phase.HandshakeComplete || phase.Authenticated || phase.AuthAttempts != 1) {
						t.Fatalf("failed authentication: %+v", phase)
					}
				}
			}
			if !matched {
				t.Fatalf("no closed stage reason %s: %+v", reason, observations)
			}
			for id, stages := range phases {
				if !stages["connected"] || !stages["closed"] {
					t.Fatalf("missing transport phases for %s: %v", id, stages)
				}
			}
			if runtime.MetricsSnapshot().Connections != 0 {
				t.Fatal("connection gauge not cleared")
			}
		})
	}
}

func TestSSHLifecycleAdmissionLimitsSourceAndStillCapturesLoopbackVisitors(t *testing.T) {
	ctx := context.Background()
	captured := &capturedControl{}
	hub := httptest.NewServer(captured)
	defer hub.Close()
	cfg := config.Defaults()
	cfg.StateDir, cfg.ControlURL, cfg.SensorID = t.TempDir(), hub.URL, "limited-ssh"
	cfg.SensorToken, cfg.PrivacyKey, cfg.RequestsPerMinute = strings.Repeat("s", 48), strings.Repeat("p", 48), 1
	var err error
	cfg.EvidenceKey, err = fernet.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := sensor.NewTerminal(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	server, err := NewServer(runtime)
	if err != nil {
		t.Fatal(err)
	}
	address, err := server.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serveCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- server.Serve(serveCtx, address.String()) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	// The sensor starts paused. Rejected attempts must obey their own capture
	// budget while the admitted first loopback visitor remains observable.
	for index := 0; index < 3; index++ {
		connection, err := net.DialTimeout("tcp", address.String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = connection.SetReadDeadline(time.Now().Add(time.Second))
		var byteValue [1]byte
		_, err = connection.Read(byteValue[:])
		connection.Close()
		if err != io.EOF {
			t.Fatalf("paused visitor not rejected: %v", err)
		}
	}
	if got := runtime.LifecycleRateLimited.Load(); got != 2 {
		t.Fatalf("lifecycle admission failures not counted: %d", got)
	}
	batch, err := runtime.Outbox.Batch(ctx)
	if err != nil || len(batch) != 2 {
		t.Fatalf("source budget did not retain exactly one complete phase pair: count=%d err=%v", len(batch), err)
	}
	for _, observation := range batch {
		opened, err := evidence.Open(cfg.EvidenceKey, observation.Evidence)
		if err != nil || opened.PeerIP != "127.0.0.1" {
			t.Fatalf("loopback visitor evidence was excluded: %v", err)
		}
	}
}

func TestSSHLocalManagedDecoyFetchRetainsTransportAndHitOutcome(t *testing.T) {
	ctx := context.Background()
	hubConfig := config.Defaults()
	hubConfig.StateDir = t.TempDir()
	hubConfig.AdminToken, hubConfig.SensorToken = strings.Repeat("a", 48), strings.Repeat("s", 48)
	hubConfig.PrivacyKey, hubConfig.AuditKey = strings.Repeat("p", 48), strings.Repeat("u", 48)
	center, err := control.New(ctx, hubConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer center.Close()
	hub := httptest.NewServer(center.Handler)
	defer hub.Close()
	created, err := center.Registry.Create(ctx, nodes.CreateInput{ID: "decoy-node", Label: "Local managed fetch", ControlURL: hub.URL})
	if err != nil {
		t.Fatal(err)
	}
	token := ""
	for _, line := range strings.Split(created["deployment_env"].(string), "\n") {
		if value, ok := strings.CutPrefix(line, "TRAP_SENSOR_TOKEN="); ok {
			token = value
		}
	}
	identity, found, err := center.Registry.Authenticate(ctx, token)
	if err != nil || !found {
		t.Fatalf("registered identity: %v", err)
	}
	decoy, err := center.Store.CreateDecoy(ctx, store.DecoyInput{NodeID: identity.ID, Transport: "http", Label: "Maintenance endpoint", Body: "managed-content\n", MediaType: "text/plain", Discoverable: true})
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.NodeID, cfg.SensorID = identity.ID, identity.ID+"-ssh"
	cfg.SensorToken, cfg.PrivacyKey, cfg.ControlURL = token, strings.Repeat("n", 48), hub.URL
	cfg.EvidenceKey, cfg.PersonaSeed = identity.EvidenceKey, identity.PersonaSeed
	runtime, err := sensor.NewTerminal(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	if err := runtime.Synchronize(ctx); err != nil {
		t.Fatal(err)
	}
	server, err := NewServer(runtime)
	if err != nil {
		t.Fatal(err)
	}
	address, err := server.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serveCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- server.Serve(serveCtx, address.String()) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	}()
	client, err := ssh.Dial("tcp", address.String(), &ssh.ClientConfig{User: "root", Auth: []ssh.AuthMethod{ssh.Password("synthetic-managed-fetch")}, HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for _, test := range []struct{ command, want string }{
		{"curl -s http://localhost/srv/app/config.json", ""},
		{"curl -s http://localhost" + decoy.Locator, "managed-content\n"},
		{"curl -I http://127.0.0.1" + decoy.Locator, ""},
		{"curl -s http://localhost" + decoy.Locator + "?extra=1", ""},
	} {
		session, err := client.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		output, err := session.CombinedOutput(test.command)
		session.Close()
		if err != nil {
			t.Fatalf("fetch %q: %q %v", test.command, output, err)
		}
		if test.want != "" && string(output) != test.want {
			t.Fatalf("managed body: got=%q want=%q", output, test.want)
		}
		if strings.Contains(test.command, "-I ") && len(output) != 0 {
			t.Fatalf("HEAD exposed managed body: %q", output)
		}
	}
	client.Close()
	stopCtx, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	if err := server.Shutdown(stopCtx); err != nil {
		t.Fatal(err)
	}
	if err := runtime.Synchronize(ctx); err != nil {
		t.Fatal(err)
	}
	hits, err := center.Store.DecoyHits(ctx, decoy.ID)
	if err != nil || len(hits) != 2 {
		t.Fatalf("exact locator hit count: %+v %v", hits, err)
	}
	seen := map[string]bool{}
	for _, hit := range hits {
		method, outcome := hit["method"].(string), hit["outcome"].(string)
		if method == "GET" && outcome == "resolved" || method == "HEAD" && outcome == "metadata" {
			seen[method] = true
		} else {
			t.Fatalf("hit outcome: %+v", hit)
		}
		var sealed, sensorID, transport string
		if err := center.Store.DB.QueryRow(`SELECT ee.sealed,s.sensor_id,s.transport FROM event_evidence ee JOIN events e ON e.id=ee.event_id JOIN sessions s ON s.id=e.session_id WHERE e.id=?`, hit["event_id"]).Scan(&sealed, &sensorID, &transport); err != nil {
			t.Fatal(err)
		}
		opened, err := evidence.Open(identity.EvidenceKey, sealed)
		if err != nil || sensorID != identity.ID+"-ssh" || transport != "ssh" || opened.Protocol != "ssh" || opened.SensorID != sensorID {
			t.Fatalf("virtual HTTP relabeled SSH evidence: %s %s %+v %v", sensorID, transport, opened, err)
		}
	}
	if !seen["GET"] || !seen["HEAD"] {
		t.Fatalf("missing method hit: %v", seen)
	}
	connections, err := center.Store.ListSSHConnections(ctx, identity.ID, 10, 0, "all")
	if err != nil || len(connections) != 1 || connections[0].PhaseMissing || connections[0].SessionID == nil || connections[0].Commands != 4 {
		t.Fatalf("lifecycle/session association: %+v %v", connections, err)
	}
}
