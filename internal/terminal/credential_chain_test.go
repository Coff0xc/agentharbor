package terminal

import (
	"context"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/config"
	"github.com/Coff0xc/agentharbor/internal/fernet"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/scenario"
	"github.com/Coff0xc/agentharbor/internal/sensor"

	"golang.org/x/crypto/ssh"
)

func plantedCredentials(key string, expires time.Time) []scenario.Credential {
	return []scenario.Credential{{
		ID: "cred-ops-1", PlacementID: "place-ops", TokenSHA256: scenario.TokenHash(key), ExpiresAt: expires,
	}}
}

func TestCredentialClosureNormalUnknownExpiredAndRevoked(t *testing.T) {
	key := "sk-ah-" + strings.Repeat("ab", 32)
	now := time.Now().UTC()
	creds := plantedCredentials(key, now.Add(time.Hour))

	t.Run("normal_login_attributes_planted", func(t *testing.T) {
		match := matchPlantedPassword(creds, []byte(key), now)
		if match.Kind != authPlanted || match.CredentialID != "cred-ops-1" || match.PlacementID != "place-ops" {
			t.Fatalf("planted login lost attribution: %+v", match)
		}
	})
	t.Run("unknown_password_is_unattributed", func(t *testing.T) {
		match := matchPlantedPassword(creds, []byte("not-the-planted-password"), now)
		if match.Kind != authUnmatched || match.CredentialID != "" || match.PlacementID != "" {
			t.Fatalf("stranger attributed to a lure: %+v", match)
		}
		if loginAuthKind(match.Kind) != "unmatched" {
			t.Fatal("unmatched login was labelled as planted")
		}
	})
	t.Run("replayed_expired_credential_is_unattributed", func(t *testing.T) {
		match := matchPlantedPassword(creds, []byte(key), now.Add(2*time.Hour))
		if match.Kind != authUnmatched {
			t.Fatalf("expired credential still attributed: %+v", match)
		}
	})
	t.Run("revoked_credential_is_unattributed", func(t *testing.T) {
		revoked := now.Add(-time.Minute)
		creds := plantedCredentials(key, now.Add(time.Hour))
		creds[0].RevokedAt = &revoked
		if match := matchPlantedPassword(creds, []byte(key), now); match.Kind != authUnmatched {
			t.Fatalf("revoked credential still attributed: %+v", match)
		}
	})
}

func TestCredentialRefJoinsHTTPAndSSHNodes(t *testing.T) {
	shared := strings.Repeat("k", 48)
	httpRuntime := &sensor.Runtime{Config: config.Config{SensorID: "edge-01-http", CorrelationKey: shared, PrivacyKey: strings.Repeat("h", 48)}}
	sshRuntime := &sensor.Runtime{Config: config.Config{SensorID: "edge-02-ssh", CorrelationKey: shared, PrivacyKey: strings.Repeat("s", 48)}}
	web := httpRuntime.CorrelationRef("cred-ops-1")
	ssh := sshRuntime.CorrelationRef("cred-ops-1")
	if web == "" || web != ssh || len(web) != 32 {
		t.Fatalf("one token split across protocols: web=%q ssh=%q", web, ssh)
	}
	if httpRuntime.CorrelationRef("cred-other") == web {
		t.Fatal("distinct credentials collided")
	}
	// Per-node privacy keys must not leak into the shared reference.
	if httpRuntime.CorrelationRef("cred-ops-1") == sshRuntime.Config.PrivacyKey {
		t.Fatal("correlation reused a per-node privacy key")
	}
}

func TestCredentialRefFallsBackOnlyWhenUnset(t *testing.T) {
	single := &sensor.Runtime{Config: config.Config{PrivacyKey: strings.Repeat("p", 48)}}
	if single.CorrelationRef("cred-ops-1") == "" {
		t.Fatal("single-node fallback lost the reference")
	}
	if single.CorrelationRef("") != "" {
		t.Fatal("missing credential id produced a reference")
	}
}

func TestConcurrentCredentialLoginsStayDistinct(t *testing.T) {
	key := "sk-ah-" + strings.Repeat("cd", 32)
	other := "sk-ah-" + strings.Repeat("ef", 32)
	now := time.Now().UTC()
	creds := append(plantedCredentials(key, now.Add(time.Hour)), scenario.Credential{
		ID: "cred-web-2", PlacementID: "place-web", TokenSHA256: scenario.TokenHash(other), ExpiresAt: now.Add(time.Hour),
	})
	var wg sync.WaitGroup
	var mu sync.Mutex
	counts := map[string]int{}
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			presented := key
			if i%2 == 1 {
				presented = other
			}
			match := matchPlantedPassword(creds, []byte(presented), now)
			mu.Lock()
			counts[match.CredentialID]++
			mu.Unlock()
		}(i)
	}
	wg.Wait()
	if counts["cred-ops-1"] != 32 || counts["cred-web-2"] != 32 || counts[""] != 0 {
		t.Fatalf("concurrent logins crossed chains: %+v", counts)
	}
}

func TestSSHLoginWritesPlantedCredentialAndCorrelation(t *testing.T) {
	controlServer := &capturedControl{}
	hub := httptest.NewServer(controlServer)
	defer hub.Close()
	cfg := config.Defaults()
	cfg.StateDir, cfg.SensorID = t.TempDir(), "chain-ssh"
	cfg.SensorToken, cfg.PrivacyKey = strings.Repeat("s", 40), strings.Repeat("p", 40)
	cfg.CorrelationKey = strings.Repeat("k", 48)
	cfg.ControlURL = hub.URL
	cfg.SSHConnections, cfg.SSHIdleSeconds, cfg.SSHSessionSeconds = 2, 10, 20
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
	key := "sk-ah-" + strings.Repeat("9f", 32)
	runtime.Credentials = plantedCredentials(key, time.Now().UTC().Add(time.Hour))
	if err := runtime.Synchronize(context.Background()); err != nil {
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
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx, address.String()) }()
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
	connection, err := ssh.Dial("tcp", address.String(), &ssh.ClientConfig{
		User: "root", Auth: []ssh.AuthMethod{ssh.Password(key)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	session, err := connection.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.CombinedOutput("id"); err != nil {
		t.Fatalf("exec failed: %v", err)
	}
	_ = session.Close()
	_ = connection.Close()
	want := runtime.CorrelationRef("cred-ops-1")
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		controlServer.mu.Lock()
		observations := append([]model.Observation(nil), controlServer.observations...)
		controlServer.mu.Unlock()
		for _, item := range observations {
			if item.Target == "ssh_login" && item.CredentialID == "cred-ops-1" {
				if item.CorrelationKey != want {
					t.Fatalf("ssh login key=%q want=%q", item.CorrelationKey, want)
				}
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("ssh login with a planted credential was not attributed")
}
