package terminal

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/config"
	"github.com/Coff0xc/agentharbor/internal/control"
	"github.com/Coff0xc/agentharbor/internal/evidence"
	"github.com/Coff0xc/agentharbor/internal/fernet"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/nodes"
	"github.com/Coff0xc/agentharbor/internal/sensor"

	"golang.org/x/crypto/ssh"
)

type capturedControl struct {
	mu           sync.Mutex
	observations []model.Observation
}

func (value *capturedControl) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Content-Type", "application/json")
	switch {
	case request.Method == http.MethodPost && request.URL.Path == "/internal/v1/heartbeat":
		_ = json.NewEncoder(writer).Encode(map[string]string{"status": "ok"})
	case request.Method == http.MethodGet && request.URL.Path == "/internal/v1/policy":
		_ = json.NewEncoder(writer).Encode(model.Policy{Version: 1, Mode: "observe"})
	case request.Method == http.MethodGet && request.URL.Path == "/internal/v1/directives":
		_ = json.NewEncoder(writer).Encode(map[string]any{"items": []any{}, "server_time": model.Epoch(time.Now())})
	case request.Method == http.MethodPost && request.URL.Path == "/internal/v1/interact":
		var observation model.Observation
		if err := json.NewDecoder(request.Body).Decode(&observation); err != nil {
			http.Error(writer, "invalid", http.StatusBadRequest)
			return
		}
		value.mu.Lock()
		value.observations = append(value.observations, observation)
		value.mu.Unlock()
		_ = json.NewEncoder(writer).Encode(model.Reply{Status: 200, Body: "ok\n", MediaType: "text/plain", Source: "rules"})
	default:
		http.NotFound(writer, request)
	}
}

func TestSSHExecPTYIsolationAndEncryptedEvidence(t *testing.T) {
	control := &capturedControl{}
	hub := httptest.NewServer(control)
	defer hub.Close()
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.SensorID = "lab-ssh"
	cfg.SensorToken = strings.Repeat("s", 40)
	cfg.PrivacyKey = strings.Repeat("p", 40)
	cfg.ControlURL = hub.URL
	cfg.SSHConnections = 2
	cfg.SSHIdleSeconds = 10
	cfg.SSHSessionSeconds = 20
	evidenceKey, err := fernet.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg.EvidenceKey = evidenceKey
	runtime, err := sensor.NewTerminal(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	if err := runtime.Synchronize(context.Background()); err != nil {
		t.Fatal(err)
	}
	server, err := NewServer(runtime)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := server.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx, addr.String()) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("server shutdown: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("server did not stop")
		}
	}()

	clientConfig := &ssh.ClientConfig{
		User: "root", Auth: []ssh.AuthMethod{ssh.Password("synthetic-login-password")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
	}
	connection, err := ssh.Dial("tcp", addr.String(), clientConfig)
	if err != nil {
		t.Fatal(err)
	}
	session, err := connection.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	output, err := session.CombinedOutput("cat /srv/app/config.json")
	if err != nil {
		t.Fatalf("exec failed: %v", err)
	}
	_ = session.Close()
	if !strings.Contains(string(output), "service") {
		t.Fatalf("unexpected config output: %q", output)
	}

	if channel, requests, err := connection.OpenChannel("direct-tcpip", ssh.Marshal(struct {
		HostToConnect  string
		PortToConnect  uint32
		Originator     string
		OriginatorPort uint32
	}{"127.0.0.1", 9, "127.0.0.1", 1})); err == nil {
		_ = channel.Close()
		go ssh.DiscardRequests(requests)
		t.Fatal("direct-tcpip channel was accepted")
	}
	subsystem, err := connection.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := subsystem.RequestSubsystem("sftp"); err == nil {
		t.Fatal("sftp subsystem was accepted")
	}
	_ = subsystem.Close()

	interactive, err := connection.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := interactive.RequestPty("xterm", 40, 120, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	stdin, err := interactive.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := interactive.Shell(); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(stdin, "mkdir -p /tmp/review; cd /tmp/review; echo marker > note; cat note\nexit\n"); err != nil {
		t.Fatal(err)
	}
	if err := interactive.Wait(); err != nil {
		t.Fatalf("interactive shell failed: %v", err)
	}
	commandOutputs := map[string]string{}
	for _, test := range []struct {
		command, name, mode string
		size                int
	}{
		{"ls -l /srv/app/config.json", "config.json", "-rw-r--r--", len(output)},
		{"ls -l /tmp/review", "note", "-rw-r--r--", len("marker\n")},
		{"ls -l /tmp/review/note", "note", "-rw-r--r--", len("marker\n")},
		{"ls -l /tmp", "review/", "drwxr-xr-x", 0},
	} {
		session, err := connection.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		listing, err := session.CombinedOutput(test.command)
		_ = session.Close()
		if err != nil {
			t.Fatalf("%q failed: %v; output=%q", test.command, err, listing)
		}
		assertLongEntry(t, string(listing), test.name, test.mode, test.size)
		commandOutputs[test.command] = string(listing)
	}
	if commandOutputs["ls -l /tmp/review"] != commandOutputs["ls -l /tmp/review/note"] {
		t.Fatalf("cross-channel direct and directory entries differ: %v", commandOutputs)
	}
	unameAll := "Linux " + runtime.Persona.Hostname + " 6.1.0-28-amd64 #1 SMP PREEMPT_DYNAMIC Debian 6.1.119-1 (2024-11-22) x86_64 GNU/Linux\n"
	for _, test := range []struct {
		command, output string
	}{
		{"uname -s -v -n -r -m", strings.TrimSuffix(unameAll, " GNU/Linux\n") + "\n"},
		{"/usr/bin/uname -mn", runtime.Persona.Hostname + " x86_64\n"},
		{"uname --processor --hardware-platform", "unknown unknown\n"},
		{"uname --kernel-name --kernel-version --nodename --kernel-release --machine", strings.TrimSuffix(unameAll, " GNU/Linux\n") + "\n"},
		{"uname -a", unameAll},
		{"uname --all", unameAll},
	} {
		session, err := connection.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		output, err := session.CombinedOutput(test.command)
		_ = session.Close()
		if err != nil || string(output) != test.output {
			t.Fatalf("%q: output=%q err=%v; want %q", test.command, output, err, test.output)
		}
		commandOutputs[test.command] = string(output)
	}
	_ = connection.Close()

	second, err := ssh.Dial("tcp", addr.String(), clientConfig)
	if err != nil {
		t.Fatal(err)
	}
	secondSession, err := second.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	isolated, _ := secondSession.CombinedOutput("cat /tmp/review/note")
	_ = secondSession.Close()
	_ = second.Close()
	if strings.TrimSpace(string(isolated)) == "marker" {
		t.Fatal("virtual state leaked across SSH connections")
	}

	control.mu.Lock()
	observations := append([]model.Observation(nil), control.observations...)
	control.mu.Unlock()
	if len(observations) < 5 {
		t.Fatalf("expected login and command observations, got %d", len(observations))
	}
	for _, observation := range observations {
		if strings.Contains(observation.Evidence, "synthetic-login-password") || strings.Contains(observation.Evidence, "/srv/app/config.json") {
			t.Fatal("sealed evidence exposed plaintext")
		}
	}
	unattributed := false
	for _, observation := range observations {
		if observation.Target == "ssh_login" && len(observation.Signals) == 1 && observation.Signals[0] == model.SignalUnattributedLogin {
			if observation.CredentialID != "" || observation.CorrelationKey != "" {
				t.Fatalf("unmatched login invented attribution: %+v", observation)
			}
			unattributed = true
		}
	}
	if !unattributed {
		t.Fatal("loose login was not marked unattributed_login")
	}
	found := false
	recordedOutputs := 0
	for _, observation := range observations {
		record, err := evidence.Open(evidenceKey, observation.Evidence)
		if err != nil {
			t.Fatal(err)
		}
		if record.Terminal != nil && record.Terminal.Stdin == "cat /srv/app/config.json" {
			found = true
			if record.Terminal.ExitStatus != 0 || !strings.Contains(record.Terminal.Stdout, "service") {
				t.Fatalf("unexpected terminal capture: %+v", record.Terminal)
			}
		}
		if record.Terminal != nil {
			if output, exists := commandOutputs[record.Terminal.Stdin]; exists {
				recordedOutputs++
				if record.Terminal.Stdout != output || record.Terminal.Stderr != "" || record.Terminal.ExitStatus != 0 || record.Terminal.OutputTruncated {
					t.Fatalf("command evidence differs from SSH output: %+v; want %q", record.Terminal, output)
				}
			}
		}
	}
	if !found {
		t.Fatal("command recording was not delivered")
	}
	if recordedOutputs != len(commandOutputs) {
		t.Fatalf("expected %d encrypted command records, got %d", len(commandOutputs), recordedOutputs)
	}
}

func TestRejectedTCPConnectionsDoNotBlockPolicyRecovery(t *testing.T) {
	ctx := context.Background()
	hubConfig := config.Defaults()
	hubConfig.StateDir = t.TempDir()
	hubConfig.AdminToken = strings.Repeat("a", 48)
	hubConfig.SensorToken = strings.Repeat("s", 48)
	hubConfig.PrivacyKey = strings.Repeat("p", 48)
	hubConfig.AuditKey = strings.Repeat("u", 48)
	// This test drains 2,050 independent transport phases in one synchronization.
	hubConfig.RequestsPerMinute = 10000
	center, err := control.New(ctx, hubConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer center.Close()
	hub := httptest.NewServer(center.Handler)
	defer hub.Close()
	created, err := center.Registry.Create(ctx, nodes.CreateInput{
		ID: "recovery-node", Label: "SSH policy recovery", ControlURL: hub.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	deployment, ok := created["deployment_env"].(string)
	if !ok {
		t.Fatal("node deployment environment missing")
	}
	token := ""
	for _, line := range strings.Split(deployment, "\n") {
		if value, found := strings.CutPrefix(line, "TRAP_SENSOR_TOKEN="); found {
			token = value
			break
		}
	}
	identity, registered, err := center.Registry.Authenticate(ctx, token)
	if err != nil || !registered {
		t.Fatalf("registered node identity: registered=%v err=%v", registered, err)
	}
	paused, changed, err := center.Store.ChangePolicy(ctx, model.PolicyChange{
		ExpectedVersion: 1, Mode: "paused", TTLSeconds: 900,
	}, identity.ID)
	if err != nil || !changed {
		t.Fatalf("pause node: changed=%v err=%v", changed, err)
	}
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.NodeID, cfg.SensorID = identity.ID, identity.ID+"-ssh"
	cfg.SensorToken, cfg.PrivacyKey = token, strings.Repeat("n", 48)
	cfg.EvidenceKey, cfg.PersonaSeed = identity.EvidenceKey, identity.PersonaSeed
	cfg.ControlURL = hub.URL
	runtime, err := sensor.NewTerminal(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	if err := runtime.Synchronize(ctx); err != nil {
		t.Fatal(err)
	}
	if !runtime.Paused() {
		t.Fatal("node did not receive paused policy")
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
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("server shutdown: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("server did not stop")
		}
	}()

	const rejectedConnections = 1025
	for index := 0; index < rejectedConnections; index++ {
		connection, err := net.DialTimeout("tcp", address.String(), time.Second)
		if err != nil {
			t.Fatalf("rejected connection %d: %v", index, err)
		}
		if err := connection.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			connection.Close()
			t.Fatal(err)
		}
		var greeting [1]byte
		_, readErr := connection.Read(greeting[:])
		connection.Close()
		if readErr != io.EOF {
			t.Fatalf("paused connection %d was not closed before SSH greeting: %v", index, readErr)
		}
	}
	beforeRecovery := runtime.MetricsSnapshot()
	if beforeRecovery.Rejected != rejectedConnections {
		t.Fatalf("rejected connections=%d, want %d", beforeRecovery.Rejected, rejectedConnections)
	}
	if _, changed, err := center.Store.ChangePolicy(ctx, model.PolicyChange{
		ExpectedVersion: paused.Version, Mode: "observe", TTLSeconds: 900,
	}, identity.ID); err != nil || !changed {
		t.Fatalf("resume node: changed=%v err=%v", changed, err)
	}
	if err := runtime.Synchronize(ctx); err != nil {
		t.Fatalf("rejected TCP connections blocked heartbeat and policy recovery: %v; metrics=%+v", err, beforeRecovery)
	}
	if runtime.Paused() || beforeRecovery.Connections != 0 {
		t.Fatalf("node did not recover with zero active connections: metrics=%+v", beforeRecovery)
	}

	connection, err := ssh.Dial("tcp", address.String(), &ssh.ClientConfig{
		User: "root", Auth: []ssh.AuthMethod{ssh.Password("synthetic-recovery-password")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("SSH did not accept connections after policy recovery: %v", err)
	}
	defer connection.Close()
	if snapshot := runtime.MetricsSnapshot(); snapshot.Connections != 1 {
		t.Fatalf("active connections=%d, want 1", snapshot.Connections)
	}
	session, err := connection.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	output, err := session.CombinedOutput("whoami")
	session.Close()
	if err != nil || strings.TrimSpace(string(output)) != "root" {
		t.Fatalf("recovered SSH command: output=%q err=%v", output, err)
	}
	connection.Close()
	shutdownCtx, stopShutdown := context.WithTimeout(ctx, 5*time.Second)
	defer stopShutdown()
	if err := server.Shutdown(shutdownCtx); err != nil {
		t.Fatal(err)
	}
	if snapshot := runtime.MetricsSnapshot(); snapshot.Connections != 0 || snapshot.Commands != 1 || snapshot.Rejected != rejectedConnections {
		t.Fatalf("connection gauge or command/rejection counters changed: %+v", snapshot)
	}
	if err := runtime.Synchronize(ctx); err != nil {
		t.Fatalf("post-close heartbeat: %v", err)
	}
	var events int
	if err := center.Store.DB.QueryRow("SELECT COUNT(*) FROM events").Scan(&events); err != nil || events != 2 {
		t.Fatalf("recovered login and command evidence: events=%d err=%v", events, err)
	}
	t.Logf("rejected %d raw TCP connections; heartbeat and policy recovered; login and command retained", rejectedConnections)
}
