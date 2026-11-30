package control

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/config"
	"github.com/Coff0xc/agentharbor/internal/evidence"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/sensor"
	"github.com/Coff0xc/agentharbor/internal/terminal"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"
)

func registeredRuntime(t *testing.T, fixture *controlFixture, transport string) *sensor.Runtime {
	t.Helper()
	hub := httptest.NewServer(fixture.server.Handler)
	t.Cleanup(hub.Close)
	identity, ok, err := fixture.server.Registry.Authenticate(context.Background(), fixture.node)
	if err != nil || !ok {
		t.Fatalf("registered identity: %v", err)
	}
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.NodeID, cfg.SensorID = identity.ID, identity.ID+"-"+transport
	cfg.PersonaSeed, cfg.EvidenceKey = identity.PersonaSeed, identity.EvidenceKey
	cfg.PrivacyKey, cfg.SensorToken = strings.Repeat("p", 48), fixture.node
	cfg.ControlURL = hub.URL
	var runtime *sensor.Runtime
	if transport == "ssh" {
		runtime, err = sensor.NewTerminal(context.Background(), cfg)
	} else {
		runtime, err = sensor.NewHTTP(context.Background(), cfg)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runtime.Close() })
	if err := runtime.Synchronize(context.Background()); err != nil {
		t.Fatal(err)
	}
	return runtime
}

func TestSSHVirtualHTTPUsesBoundEvidenceAndKeepsQueueLive(t *testing.T) {
	fixture := newControlFixture(t)
	runtime := registeredRuntime(t, fixture, "ssh")
	server, err := terminal.NewServer(runtime)
	if err != nil {
		t.Fatal(err)
	}
	address, err := server.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx, address.String()) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(10 * time.Second):
			t.Error("SSH server did not stop")
		}
	})
	client, err := ssh.Dial("tcp", address.String(), &ssh.ClientConfig{
		User: "root", Auth: []ssh.AuthMethod{ssh.Password("synthetic-regression-password")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for _, command := range []string{"curl http://127.0.0.1:8080/config.json", "wget http://localhost/config.json", "whoami"} {
		session, err := client.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		output, err := session.CombinedOutput(command)
		session.Close()
		if err != nil || strings.Contains(string(output), "Failed to connect") {
			t.Fatalf("virtual command %q: %v, %q", command, err, output)
		}
		if command != "whoami" && !strings.Contains(string(output), "db_host") {
			t.Fatalf("virtual fetch returned no synthetic config: %q", output)
		}
	}
	if err := runtime.Synchronize(context.Background()); err != nil {
		t.Fatalf("queue stopped synchronizing: %v", err)
	}
	if pending, err := runtime.Outbox.Pending(context.Background()); err != nil || pending != 0 {
		t.Fatalf("pending=%d err=%v", pending, err)
	}
	rows, err := fixture.server.Store.DB.Query("SELECT sealed FROM event_evidence")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	fetches := 0
	for rows.Next() {
		var sealed string
		if err := rows.Scan(&sealed); err != nil {
			t.Fatal(err)
		}
		opened, err := evidence.Open(runtime.Config.EvidenceKey, sealed)
		if err != nil || opened.Protocol != "ssh" || opened.SensorID != "edge-01-ssh" {
			t.Fatalf("invalid evidence binding: %+v %v", opened, err)
		}
		if strings.HasPrefix(opened.Summary, "GET ") {
			fetches++
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if fetches != 2 {
		t.Fatalf("recorded virtual fetches=%d, want 2", fetches)
	}
}

func TestLegacySSHFetchQueueRecoversAcrossRestart(t *testing.T) {
	fixture := newControlFixture(t)
	runtime := registeredRuntime(t, fixture, "ssh")
	ctx := context.Background()
	observation := runtime.Observation("203.0.113.8", strings.Repeat("a", 64), "ssh", "config", nil, "SSH", "")
	observation.Respond = true
	sealed, err := evidence.Capture(runtime.Config.EvidenceKey, "203.0.113.8", "http", "GET /config.json", "GET /config.json\n", observation.EventID, observation.SensorID, nil)
	if err != nil {
		t.Fatal(err)
	}
	observation.Evidence = sealed
	before, err := evidence.Open(runtime.Config.EvidenceKey, sealed)
	if err != nil {
		t.Fatal(err)
	}
	if err := runtime.Outbox.Put(ctx, observation); err != nil {
		t.Fatal(err)
	}
	if err := runtime.Close(); err != nil {
		t.Fatal(err)
	}
	lostAcknowledgement := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/internal/v1/interact" {
			recorded := httptest.NewRecorder()
			fixture.server.Handler.ServeHTTP(recorded, request)
			if recorded.Code != http.StatusOK {
				t.Errorf("repaired observation was not accepted: %d", recorded.Code)
			}
			http.Error(writer, "synthetic lost acknowledgement", http.StatusServiceUnavailable)
			return
		}
		fixture.server.Handler.ServeHTTP(writer, request)
	}))
	defer lostAcknowledgement.Close()
	cfg := runtime.Config
	cfg.ControlURL = lostAcknowledgement.URL
	firstRestart, err := sensor.NewTerminal(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := firstRestart.Synchronize(ctx); err == nil {
		t.Fatal("missing acknowledgement was accepted")
	}
	pending, err := firstRestart.Outbox.Batch(ctx)
	if err != nil || len(pending) != 1 || pending[0].Evidence == sealed {
		t.Fatalf("corrected envelope was not persisted before send: %d, %v", len(pending), err)
	}
	if err := firstRestart.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := sensor.NewTerminal(ctx, runtime.Config)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if err := restarted.Synchronize(ctx); err != nil {
		t.Fatalf("legacy fetch permanently blocks queue: %v", err)
	}
	var stored string
	if err := fixture.server.Store.DB.QueryRow("SELECT sealed FROM event_evidence WHERE event_id=?", observation.EventID.String()).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	after, err := evidence.Open(runtime.Config.EvidenceKey, stored)
	if err != nil || after.Protocol != "ssh" || after.EventID != before.EventID || after.ObservedAt != before.ObservedAt || after.InputSHA256 != before.InputSHA256 || after.Summary != before.Summary || after.PeerIP != before.PeerIP {
		t.Fatalf("legacy evidence was not preserved: %+v %v", after, err)
	}
	if stored != pending[0].Evidence {
		t.Fatal("replaying a repaired event changed its encrypted fingerprint")
	}
	var count int
	if err := fixture.server.Store.DB.QueryRow("SELECT COUNT(*) FROM events WHERE id=?", observation.EventID.String()).Scan(&count); err != nil || count != 1 {
		t.Fatalf("repaired event was not deduplicated: %d, %v", count, err)
	}
}

func TestLegacySSHRepairRejectsUnrelatedEvidence(t *testing.T) {
	for _, mismatch := range []string{"event", "sensor", "peer", "summary"} {
		t.Run(mismatch, func(t *testing.T) {
			fixture := newControlFixture(t)
			runtime := registeredRuntime(t, fixture, "ssh")
			ctx := context.Background()
			observation := runtime.Observation("203.0.113.8", strings.Repeat("a", 64), "ssh", "config", nil, "SSH", "")
			observation.Respond = true
			id, sensorID, peer, summary := observation.EventID, observation.SensorID, "203.0.113.8", "GET /config.json"
			switch mismatch {
			case "event":
				id = uuid.New()
			case "sensor":
				sensorID = "other-node-ssh"
			case "peer":
				peer = "203.0.113.9"
			case "summary":
				summary = "unrelated HTTP evidence"
			}
			sealed, err := evidence.Capture(runtime.Config.EvidenceKey, peer, "http", summary, "synthetic", id, sensorID, nil)
			if err != nil {
				t.Fatal(err)
			}
			observation.Evidence = sealed
			if _, err := runtime.Deliver(ctx, observation); err == nil {
				t.Fatal("unrelated evidence was repaired or accepted")
			}
			batch, err := runtime.Outbox.Batch(ctx)
			if err != nil || len(batch) != 1 || batch[0].Evidence != sealed {
				t.Fatalf("unrelated evidence changed or disappeared: %v", err)
			}
		})
	}
}

func TestContainmentSynchronizesSiblingSensors(t *testing.T) {
	fixture := newControlFixture(t)
	httpRuntime := registeredRuntime(t, fixture, "http")
	sshRuntime := registeredRuntime(t, fixture, "ssh")
	ctx := context.Background()
	peer := "203.0.113.17"
	for _, runtime := range []*sensor.Runtime{httpRuntime, sshRuntime} {
		transport := "http"
		method := model.Method("GET")
		if runtime == sshRuntime {
			transport, method = "ssh", "SSH"
		}
		observation := runtime.Observation(peer, strings.Repeat("b", 64), transport, "root", nil, method, "")
		if err := runtime.Record(ctx, peer, observation, "synthetic containment", "synthetic", nil); err != nil {
			t.Fatal(err)
		}
		_, err := fixture.server.Store.DB.Exec(`INSERT INTO containment(session_id,sensor_id,peer_ref,expires_at,created)
			SELECT id,sensor_id,peer_ref,?,? FROM sessions WHERE sensor_id=?`, model.Epoch(time.Now().Add(15*time.Minute)), model.Epoch(time.Now()), runtime.Config.SensorID)
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, runtime := range []*sensor.Runtime{httpRuntime, sshRuntime} {
		if err := runtime.Synchronize(ctx); err != nil {
			t.Fatalf("sibling directive rejected for %s: %v", runtime.Config.SensorID, err)
		}
		if !runtime.Blocked(peer) || runtime.Paused() {
			t.Fatalf("containment did not apply while retaining fresh policy: %s", runtime.Config.SensorID)
		}
	}
	if _, err := fixture.server.Store.DB.Exec("DELETE FROM containment"); err != nil {
		t.Fatal(err)
	}
	for _, runtime := range []*sensor.Runtime{httpRuntime, sshRuntime} {
		if err := runtime.Synchronize(ctx); err != nil || runtime.Blocked(peer) {
			t.Fatalf("containment release failed: %v", err)
		}
	}
}
