package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/fernet"
	"github.com/Coff0xc/agentharbor/internal/scenario"
)

func TestAIDecoyHealthReflectsUnusablePlacement(t *testing.T) {
	key, err := fernet.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TRAP_AIDECOY_EVIDENCE_KEY", key)
	t.Setenv("TRAP_AIDECOY_TRUSTED_PROXY", "")
	for _, expired := range []bool{false, true} {
		t.Run(fmt.Sprint(expired), func(t *testing.T) {
			now := time.Now()
			bundle, err := scenario.Generate(appScenarioSpec(now, false), now)
			if err != nil {
				t.Fatal(err)
			}
			gateway := bundle.Gateway()
			if expired {
				gateway.Credentials[0].ExpiresAt = now.Add(-time.Hour)
			}
			dir := t.TempDir()
			file := filepath.Join(dir, "gateway.json")
			saveAppScenarioJSON(t, file, gateway)
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			port := listener.Addr().(*net.TCPAddr).Port
			listener.Close()
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() {
				done <- serveAIDecoy(ctx, []string{"--host", "127.0.0.1", "--port", strconv.Itoa(port), "--gateway", file, "--state-dir", dir}, io.Discard)
			}()
			defer func() {
				cancel()
				select {
				case err := <-done:
					if err != nil {
						t.Error(err)
					}
				case <-time.After(5 * time.Second):
					t.Error("aidecoy did not stop")
				}
			}()
			client := &http.Client{Timeout: time.Second, Transport: &http.Transport{}}
			defer client.CloseIdleConnections()
			var response *http.Response
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				response, err = client.Get(fmt.Sprintf("http://127.0.0.1:%d/_aidecoy/healthz", port))
				if err == nil {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if err != nil {
				t.Fatal("health endpoint unavailable", err)
			}
			defer response.Body.Close()
			var status struct {
				Credentials scenario.CredentialStatus `json:"credentials"`
			}
			if err := json.NewDecoder(response.Body).Decode(&status); err != nil {
				t.Fatal(err)
			}
			want := http.StatusOK
			if expired {
				want = http.StatusServiceUnavailable
			}
			if response.StatusCode != want || status.Credentials.Source != "running_registry" || (status.Credentials.Uncovered > 0) != expired {
				t.Fatal("health disagrees with loaded credential availability", response.StatusCode, status.Credentials)
			}
		})
	}
}
