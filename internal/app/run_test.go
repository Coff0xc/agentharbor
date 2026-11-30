package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/config"
	"github.com/Coff0xc/agentharbor/internal/evidence"
	"github.com/Coff0xc/agentharbor/internal/model"
)

func TestInitCreatesRestrictedSingleUseConfigurationWithoutPrintingSecrets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "hub.env")
	var stdout, stderr bytes.Buffer
	if err := Run(context.Background(), []string{"init", "--output", path}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		key, value, found := strings.Cut(line, "=")
		if found {
			values[key] = value
		}
	}
	seen := map[string]bool{}
	for _, key := range []string{"TRAP_ADMIN_TOKEN", "TRAP_SENSOR_TOKEN", "TRAP_PRIVACY_KEY", "TRAP_AUDIT_KEY", "TRAP_APPROVER_TOKEN", "TRAP_EVIDENCE_KEY"} {
		if strings.Contains(stdout.String(), values[key]) || strings.Contains(stderr.String(), values[key]) {
			t.Fatal("init output contains a secret")
		}
		if len(values[key]) < 32 || seen[values[key]] {
			t.Fatalf("%s is missing, short, or duplicated", key)
		}
		seen[values[key]] = true
	}
	for key, value := range values {
		t.Setenv(key, value)
	}
	cfg, err := config.Load("")
	if err != nil {
		t.Fatalf("generated configuration cannot load: %v", err)
	}
	for _, role := range []string{"control", "sensor", "terminal", "agent"} {
		if err := cfg.RequireSecrets(role); err != nil {
			t.Fatalf("generated configuration cannot start %s: %v", role, err)
		}
	}
	if err := Run(context.Background(), []string{"init", "--output", path}, &stdout, &stderr); err == nil {
		t.Fatal("init overwrote an existing configuration")
	}
}

func TestVerifyReportDetectsTampering(t *testing.T) {
	stateDir := t.TempDir()
	auditKey := strings.Repeat("a", 48)
	t.Setenv("TRAP_STATE_DIR", stateDir)
	t.Setenv("TRAP_ADMIN_TOKEN", strings.Repeat("b", 48))
	t.Setenv("TRAP_SENSOR_TOKEN", strings.Repeat("c", 48))
	t.Setenv("TRAP_PRIVACY_KEY", strings.Repeat("d", 48))
	t.Setenv("TRAP_AUDIT_KEY", auditKey)
	report, err := evidence.SignReport([]byte(auditKey), map[string]any{
		"format": "agentharbor-investigation-v1", "session": map[string]any{"id": "test"},
		"steps": 3, "observed_at": 1795500000.125,
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "report.json")
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if err := Run(context.Background(), []string{"verify-report", path}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	report.SHA256 = strings.Repeat("0", 64)
	raw, err = json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), []string{"verify-report", path}, &stdout, &stderr); err == nil {
		t.Fatal("tampered report passed verification")
	}
}

func TestHTTPProbeRejectsRedirectAndRequiresSuccess(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/redirect" {
			http.Redirect(writer, request, "/ready", http.StatusFound)
			return
		}
		writer.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	var stdout, stderr bytes.Buffer
	if err := Run(context.Background(), []string{"health", "--url", target.URL + "/ready"}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), []string{"health", "--url", target.URL + "/redirect"}, &stdout, &stderr); err == nil {
		t.Fatal("health probe followed a redirect")
	}
}

func TestAccessCLIRejectsPublicBindAndMissingCredentials(t *testing.T) {
	t.Setenv("TRAP_ACCESS_USER", "")
	t.Setenv("TRAP_ACCESS_PASSWORD_HASH", "")
	for _, args := range [][]string{
		{"serve", "access", "--host", "0.0.0.0"},
		{"serve", "access", "--port", "0"},
		{"serve", "access"},
	} {
		var stdout, stderr bytes.Buffer
		if err := Run(context.Background(), args, &stdout, &stderr); err == nil {
			t.Fatal("access accepted an unsafe or incomplete configuration")
		}
	}
}

func TestTerminalHealthChecksFreshQueueAndBanner(t *testing.T) {
	stateDir := t.TempDir()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr == nil {
			_, _ = connection.Write([]byte("SSH-2.0-TestServer\r\n"))
			_ = connection.Close()
		}
	}()
	_, portRaw, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	health := map[string]any{
		"updated": model.Epoch(time.Now()), "pending": 0, "delivery_failures": 0, "listening": true,
		"terminal": map[string]any{"connections": 0, "commands": 1, "rejected": 0, "errors": 0},
	}
	raw, err := json.Marshal(health)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "terminal-health.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if err := Run(context.Background(), []string{"terminal-health", "--check-banner", "--state-dir", stateDir, "--port", portRaw}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	health["pending"] = 1
	raw, _ = json.Marshal(health)
	if err := os.WriteFile(filepath.Join(stateDir, "terminal-health.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), []string{"terminal-health", "--state-dir", stateDir, "--port", portRaw}, &stdout, &stderr); err == nil {
		t.Fatal("terminal health accepted a non-empty delivery queue")
	}
	health["pending"], health["listening"] = 0, false
	raw, _ = json.Marshal(health)
	if err := os.WriteFile(filepath.Join(stateDir, "terminal-health.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), []string{"terminal-health", "--state-dir", stateDir}, &stdout, &stderr); err == nil {
		t.Fatal("terminal health accepted a stopped listener")
	}
}

func TestTerminalHealthDoesNotOpenCapturedSSHConnection(t *testing.T) {
	stateDir := t.TempDir()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan struct{}, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr == nil {
			accepted <- struct{}{}
			_, _ = connection.Write([]byte("SSH-2.0-TestServer\r\n"))
			_ = connection.Close()
		}
	}()
	_, portRaw, _ := net.SplitHostPort(listener.Addr().String())
	raw := []byte(fmt.Sprintf(`{"updated":%f,"pending":0,"listening":true}`, model.Epoch(time.Now())))
	if err := os.WriteFile(filepath.Join(stateDir, "terminal-health.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if err := Run(context.Background(), []string{"terminal-health", "--state-dir", stateDir, "--port", portRaw}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	select {
	case <-accepted:
		t.Fatal("default health check entered the captured SSH listener")
	default:
	}
}
