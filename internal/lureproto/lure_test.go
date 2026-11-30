package lureproto

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/config"
	"github.com/Coff0xc/agentharbor/internal/engine"
	"github.com/Coff0xc/agentharbor/internal/fernet"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/scenario"
	"github.com/Coff0xc/agentharbor/internal/sensor"
	"github.com/Coff0xc/agentharbor/internal/store"
)

func TestSMTPPlainAndFTPPassMatchPlantedHashes(t *testing.T) {
	key := "sk-ah-" + strings.Repeat("cd", 32)
	creds := []scenario.Credential{{
		ID: "cred-lure-1", PlacementID: "place-ops", TokenSHA256: scenario.TokenHash(key),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}}
	user, password := decodePLAIN(base64.StdEncoding.EncodeToString([]byte("\x00deploy\x00" + key)))
	if user != "deploy" {
		t.Fatalf("plain user=%q", user)
	}
	if _, ok := scenario.MatchToken(creds, []byte(password), time.Now().UTC()); !ok {
		t.Fatal("SMTP PLAIN password did not match planted hash")
	}
	if _, ok := scenario.MatchToken(creds, []byte(key), time.Now().UTC()); !ok {
		t.Fatal("FTP PASS did not match planted hash")
	}
}

func TestLureProtocolsMatchPlantedCredentials(t *testing.T) {
	runtime, database := lureRuntime(t)
	key := "sk-ah-" + strings.Repeat("cd", 32)
	runtime.Credentials = []scenario.Credential{{
		ID: "cred-lure-1", PlacementID: "place-ops", TokenSHA256: scenario.TokenHash(key),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}}
	server, _ := startLures(t, runtime)
	redisConn := dial(t, server.Addr("redis"))
	defer redisConn.Close()
	auth := "*2\r\n$4\r\nAUTH\r\n$" + strconv.Itoa(len(key)) + "\r\n" + key + "\r\n"
	if _, err := io.WriteString(redisConn, auth); err != nil {
		t.Fatal(err)
	}
	if got := readConnLine(t, redisConn); got != "+OK" {
		t.Fatalf("redis planted AUTH: %q", got)
	}
	waitEvents(t, database, `SELECT COUNT(*) FROM events WHERE signals LIKE '%planted_credential%'`, 1)
}

func TestLureUnmatchedPasswordIsNotRetained(t *testing.T) {
	runtime, database := lureRuntime(t)
	server, _ := startLures(t, runtime)
	conn := dial(t, server.Addr("redis"))
	defer conn.Close()
	secret := "not-a-planted-value"
	auth := "*2\r\n$4\r\nAUTH\r\n$" + strconv.Itoa(len(secret)) + "\r\n" + secret + "\r\n"
	if _, err := io.WriteString(conn, auth); err != nil {
		t.Fatal(err)
	}
	if got := readConnLine(t, conn); !strings.HasPrefix(got, "-ERR") {
		t.Fatalf("unmatched AUTH: %q", got)
	}
	waitEvents(t, database, `SELECT COUNT(*) FROM sessions WHERE transport='redis'`, 1)
	var sealed string
	if err := database.DB.QueryRow(`SELECT sealed FROM event_evidence ORDER BY event_id DESC LIMIT 1`).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sealed, secret) {
		t.Fatal("unmatched lure password was retained")
	}
}

func lureRuntime(t *testing.T) (*sensor.Runtime, *store.Store) {
	t.Helper()
	ctx := context.Background()
	database, err := store.Open(ctx, filepath.Join(t.TempDir(), "control.db"), strings.Repeat("a", 48))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	if _, err := database.DB.Exec(`INSERT INTO nodes(id,label,token_hash,persona_seed,version,created,revoked,evidence_key)
		VALUES('edge-01','Edge fixture',?,?,1,0,0,'')`, strings.Repeat("d", 64), strings.Repeat("e", 64)); err != nil {
		t.Fatal(err)
	}
	evidenceKey, err := fernet.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.StateDir, cfg.SensorID = t.TempDir(), "edge-01-http"
	cfg.SensorToken, cfg.PrivacyKey = strings.Repeat("s", 40), strings.Repeat("p", 40)
	cfg.EvidenceKey, cfg.RequestsPerMinute = evidenceKey, 10000
	runtime, err := sensor.NewHTTP(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runtime.Close() })
	if _, _, err := database.ChangePolicy(ctx, model.PolicyChange{
		ExpectedVersion: 1, Mode: "observe", TTLSeconds: 900,
	}, ""); err != nil {
		t.Fatal(err)
	}
	decision := engine.Engine{Store: database, MaxEvents: 1000, Persona: runtime.Persona, NodeID: "edge-01"}
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+cfg.SensorToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/internal/v1/heartbeat":
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
		case "/internal/v1/policy":
			policy, err := database.Policy(r.Context(), "")
			if err != nil {
				http.Error(w, "storage", http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(policy)
		case "/internal/v1/directives":
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{}, "server_time": model.Epoch(time.Now())})
		case "/internal/v1/interact":
			var observation model.Observation
			decoder := json.NewDecoder(io.LimitReader(r.Body, 512<<10))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&observation); err != nil {
				http.Error(w, "invalid", http.StatusBadRequest)
				return
			}
			reply, err := decision.Interact(r.Context(), observation, observation.PeerRef)
			if err != nil {
				http.Error(w, "interaction", http.StatusConflict)
				return
			}
			_ = json.NewEncoder(w).Encode(reply)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(hub.Close)
	runtime.Config.ControlURL = hub.URL
	if err := runtime.Synchronize(ctx); err != nil {
		t.Fatal(err)
	}
	return runtime, database
}

func startLures(t *testing.T, runtime *sensor.Runtime) (*Server, <-chan struct{}) {
	t.Helper()
	server, err := Open(runtime, Bind{Redis: "127.0.0.1:0", FTP: "127.0.0.1:0", SMTP: "127.0.0.1:0", MySQL: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = server.Serve(ctx); close(done) }()
	t.Cleanup(func() { cancel(); _ = server.Close(); <-done })
	return server, done
}

func waitEvents(t *testing.T, database *store.Store, query string, want int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		var n int
		if err := database.DB.QueryRow(query).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n >= want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("wanted %d events for %s", want, query)
}

func dial(t *testing.T, address string) net.Conn {
	t.Helper()
	var last error
	for i := 0; i < 50; i++ {
		conn, err := net.DialTimeout("tcp", address, 200*time.Millisecond)
		if err == nil {
			_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
			return conn
		}
		last = err
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("dial %s: %v", address, last)
	return nil
}

func readConnLine(t *testing.T, conn net.Conn) string {
	t.Helper()
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimRight(line, "\r\n")
}
