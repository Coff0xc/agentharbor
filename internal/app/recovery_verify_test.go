package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/delivery"
	"github.com/Coff0xc/agentharbor/internal/evidence"
	"github.com/Coff0xc/agentharbor/internal/fernet"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/scenario"
	"github.com/google/uuid"
)

func recoveryOutbox(t *testing.T, count int) (*delivery.Outbox, string, string, []model.Observation) {
	t.Helper()
	key, err := fernet.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "outbox.db")
	box, err := delivery.OpenOutbox(context.Background(), path, 100)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = box.Close() })
	var observations []model.Observation
	for range count {
		observation := model.Observation{EventID: uuid.New(), SensorID: "edge-01", SessionKey: strings.Repeat("a", 64), PeerRef: strings.Repeat("b", 24), Transport: "http", Target: "config", Method: "GET", Signals: []model.Signal{}}
		observation.Evidence, err = evidence.Capture(key, "192.0.2.17", "http", "private-synthetic-summary", "GET /.env", observation.EventID, observation.SensorID, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := box.Put(context.Background(), observation); err != nil {
			t.Fatal(err)
		}
		observations = append(observations, observation)
	}
	return box, path, key, observations
}

func TestOutboxVerifyCompleteReadOnlyAndEmptyLimits(t *testing.T) {
	box, path, key, observations := recoveryOutbox(t, 61)
	t.Setenv("TRAP_EVIDENCE_KEY", key)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if err := Run(context.Background(), []string{"outbox-verify", "--database", path}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "61 observations, 61 encrypted evidence records") {
		t.Fatal("partial outbox verification")
	}
	for _, secret := range []string{key, observations[0].EventID.String(), "192.0.2.17", "private-synthetic-summary"} {
		if strings.Contains(stdout.String()+stderr.String(), secret) {
			t.Fatal("sensitive output")
		}
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("source database changed")
	}
	afterInfo, err := os.Stat(path)
	if err != nil || info.Mode() != afterInfo.Mode() {
		t.Fatal("source mode changed")
	}
	ro, err := openVerificationDatabase(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ro.Exec("DELETE FROM outbox"); err == nil {
		t.Fatal("read-only database accepted writes")
	}
	_ = ro.Close()
	if _, err := box.DB.Exec("DELETE FROM outbox"); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	if err := Run(context.Background(), []string{"outbox-verify", "--database", path}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "key pairing could not be verified") {
		t.Fatal("empty key-pairing limitation missing")
	}
}

func TestOutboxVerifyRejectsWrongHalfKeyAndEvidenceSwaps(t *testing.T) {
	for _, kind := range []string{"wrong-encryption-half", "swapped-evidence", "sensor-mismatch", "transport-mismatch", "duplicate-json", "unknown-json", "index-id", "lane", "unknown-schema", "future-schema-version", "trailing-json", "corrupt-evidence"} {
		t.Run(kind, func(t *testing.T) {
			box, path, key, observations := recoveryOutbox(t, 2)
			selected := observations[0]
			t.Setenv("TRAP_EVIDENCE_KEY", key)
			switch kind {
			case "wrong-encryption-half":
				raw, _ := base64.URLEncoding.DecodeString(key)
				raw[31] ^= 0xff
				t.Setenv("TRAP_EVIDENCE_KEY", base64.URLEncoding.EncodeToString(raw))
			case "swapped-evidence":
				selected.Evidence = observations[1].Evidence
			case "sensor-mismatch":
				selected.SensorID = "other-sensor"
			case "transport-mismatch":
				selected.Transport = "ssh"
			case "corrupt-evidence":
				selected.Evidence = "corrupted"
			case "index-id":
				if _, err := box.DB.Exec("UPDATE outbox SET id=? WHERE id=?", uuid.NewString(), selected.EventID.String()); err != nil {
					t.Fatal(err)
				}
			case "lane":
				if _, err := box.DB.Exec("UPDATE outbox SET lane='lifecycle'"); err != nil {
					t.Fatal(err)
				}
			case "unknown-schema":
				if _, err := box.DB.Exec("ALTER TABLE outbox ADD COLUMN unknown TEXT"); err != nil {
					t.Fatal(err)
				}
			case "future-schema-version":
				if _, err := box.DB.Exec("PRAGMA user_version=1"); err != nil {
					t.Fatal(err)
				}
			}
			if kind != "index-id" {
				raw, err := json.Marshal(selected)
				if err != nil {
					t.Fatal(err)
				}
				if kind == "duplicate-json" {
					raw = append(raw[:len(raw)-1], []byte(",\"Event_ID\":\""+selected.EventID.String()+"\"}")...)
				}
				if kind == "unknown-json" {
					raw = append(raw[:len(raw)-1], []byte(",\"unknown\":true}")...)
				}
				if kind == "trailing-json" {
					raw = append(raw, []byte(" {}")...)
				}
				if _, err := box.DB.Exec("UPDATE outbox SET payload=? WHERE id=?", string(raw), selected.EventID.String()); err != nil {
					t.Fatal(err)
				}
			}
			var stdout, stderr bytes.Buffer
			if err := Run(context.Background(), []string{"outbox-verify", "--database", path}, &stdout, &stderr); err == nil || stdout.Len() != 0 {
				t.Fatal("invalid outbox accepted or success printed")
			}
		})
	}
}

func TestOutboxVerifyMissingSourceAndKey(t *testing.T) {
	_, path, key, _ := recoveryOutbox(t, 0)
	t.Setenv("TRAP_EVIDENCE_KEY", "")
	var stdout, stderr bytes.Buffer
	if err := Run(context.Background(), []string{"outbox-verify", "--database", path}, &stdout, &stderr); err == nil {
		t.Fatal("missing key accepted")
	}
	t.Setenv("TRAP_EVIDENCE_KEY", key)
	missing := filepath.Join(t.TempDir(), "absent", "outbox.db")
	if err := Run(context.Background(), []string{"outbox-verify", "--database", missing}, &stdout, &stderr); err == nil {
		t.Fatal("missing source accepted")
	}
	if _, err := os.Stat(filepath.Dir(missing)); !os.IsNotExist(err) {
		t.Fatal("missing source directory created")
	}
}

func TestScenarioVerifyHistoricalBundleAndMismatch(t *testing.T) {
	created := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	spec := scenario.Spec{SchemaVersion: 1, ID: "restore-test", Revision: 1, ProjectName: "Restore Test", BaseURL: "https://api.example.test/v1", ModelID: "restore-model", Roles: []scenario.Role{{ID: "web", Kind: "web", ConnectsTo: []string{"ai"}}, {ID: "ai", Kind: "ai"}}, Placements: []scenario.Placement{{ID: "config", RoleID: "web", Path: "/srv/app/.env", ExpiresAt: created.Add(24 * time.Hour)}}}
	bundle, err := scenario.Generate(spec, created)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	bundleFile, gatewayFile := filepath.Join(directory, "bundle.json"), filepath.Join(directory, "gateway.json")
	write := func(path string, value any) {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(bundleFile, bundle)
	write(gatewayFile, bundle.Gateway())
	args := []string{"scenario-verify", "--bundle", bundleFile, "--gateway", gatewayFile}
	var stdout, stderr bytes.Buffer
	if err := Run(context.Background(), args, &stdout, &stderr); err != nil {
		t.Fatalf("historical bundle rejected: %v", err)
	}
	if !strings.Contains(stdout.String(), "1 placements, 1 credentials") || strings.Contains(stdout.String(), "sk-ah-") {
		t.Fatal("invalid scenario output")
	}
	for _, kind := range []string{"gateway-key", "gateway-revocation", "missing-gateway", "missing-bundle", "duplicate-json"} {
		t.Run(kind, func(t *testing.T) {
			write(bundleFile, bundle)
			gateway := bundle.Gateway()
			if kind == "gateway-key" {
				gateway.Credentials[0].TokenSHA256 = strings.Repeat("a", 64)
			}
			if kind == "gateway-revocation" {
				stamp := created.Add(time.Hour)
				gateway.Credentials[0].RevokedAt = &stamp
			}
			write(gatewayFile, gateway)
			if kind == "missing-gateway" {
				if err := os.Remove(gatewayFile); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "missing-bundle" {
				if err := os.Remove(bundleFile); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "duplicate-json" {
				raw, _ := os.ReadFile(gatewayFile)
				raw = append(raw[:len(raw)-1], []byte(",\"SPEC\":{}}")...)
				if err := os.WriteFile(gatewayFile, raw, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			stdout.Reset()
			if err := Run(context.Background(), args, &stdout, &stderr); err == nil || stdout.Len() != 0 {
				t.Fatal("mismatched scenario accepted")
			}
		})
	}
}
