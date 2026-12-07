package config

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestEnvironmentStateDirectorySelectsConfigurationFile(t *testing.T) {
	directory := t.TempDir()
	t.Setenv("TRAP_STATE_DIR", directory)
	previous, existed := os.LookupEnv("TRAP_SENSOR_ID")
	if err := os.Unsetenv("TRAP_SENSOR_ID"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if existed {
			_ = os.Setenv("TRAP_SENSOR_ID", previous)
		} else {
			_ = os.Unsetenv("TRAP_SENSOR_ID")
		}
	})
	if err := os.WriteFile(filepath.Join(directory, ".env"), []byte("TRAP_SENSOR_ID=from-state-directory\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SensorID != "from-state-directory" {
		t.Fatalf("sensor identity=%s, did not load state directory configuration", cfg.SensorID)
	}
}

func TestExplicitStateDirectoryOverridesEnvironment(t *testing.T) {
	t.Setenv("TRAP_STATE_DIR", t.TempDir())
	explicit := t.TempDir()
	cfg, err := Load(explicit)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.StateDir != explicit {
		t.Fatalf("state directory=%s, want explicit %s", cfg.StateDir, explicit)
	}
}

func TestRepeatedLoadsDoNotInheritDotenvValues(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("TRAP_SENSOR_ID", "")
	if err := os.Unsetenv("TRAP_SENSOR_ID"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"first-node", "second-node"} {
		directory := t.TempDir()
		if err := os.WriteFile(filepath.Join(directory, ".env"), []byte("TRAP_SENSOR_ID="+id+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(directory)
		if err != nil || cfg.SensorID != id {
			t.Fatalf("load %s got %s: %v", id, cfg.SensorID, err)
		}
		if _, exists := os.LookupEnv("TRAP_SENSOR_ID"); exists {
			t.Error("dotenv value escaped into process environment")
		}
	}
}

func TestDotenvPrecedenceAndFailedLoadIsolation(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("TRAP_SENSOR_ID", "from-environment")
	t.Setenv("TRAP_HTTP_PORT", "")
	if err := os.Unsetenv("TRAP_HTTP_PORT"); err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	if err := os.WriteFile(".env", []byte("TRAP_SENSOR_ID=from-working-directory\nTRAP_HTTP_PORT=8181\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, ".env")
	if err := os.WriteFile(path, []byte("TRAP_SENSOR_ID=from-state\nTRAP_HTTP_PORT=not-a-number\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(directory); err == nil {
		t.Fatal("invalid file value accepted")
	}
	if err := os.WriteFile(path, []byte("TRAP_SENSOR_ID=from-state\nTRAP_HTTP_PORT=8282\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(directory)
	if err != nil || cfg.SensorID != "from-environment" || cfg.HTTPPort != 8282 {
		t.Fatalf("precedence or failed-load isolation: %+v %v", cfg, err)
	}
}

func TestWindowsEnvironmentNamesRemainCaseInsensitive(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows environment compatibility")
	}
	t.Chdir(t.TempDir())
	t.Setenv("trap_sensor_id", "windows-environment")
	cfg, err := Load(t.TempDir())
	if err != nil || cfg.SensorID != "windows-environment" {
		t.Fatalf("case-insensitive environment changed: %s, %v", cfg.SensorID, err)
	}
}

func TestSSHLifecycleDefaultsAndExplicitCompatibilitySwitch(t *testing.T) {
	if !Defaults().SSHLifecycle {
		t.Fatal("SSH lifecycle capture must be enabled by default")
	}
	for _, test := range []struct {
		raw     string
		enabled bool
	}{{"true", true}, {"false", false}} {
		cfg := Defaults()
		if err := applyEnvironment(&cfg, map[string]string{"TRAP_SSH_LIFECYCLE": test.raw}); err != nil || cfg.SSHLifecycle != test.enabled {
			t.Fatalf("lifecycle setting %q: enabled=%v err=%v", test.raw, cfg.SSHLifecycle, err)
		}
	}
	cfg := Defaults()
	if err := applyEnvironment(&cfg, map[string]string{"TRAP_SSH_LIFECYCLE": "automatic"}); err == nil {
		t.Fatal("invalid lifecycle setting accepted")
	}
}

func TestSSHLifecycleCapacitiesAreExplicitAndIndependent(t *testing.T) {
	cfg := Defaults()
	if cfg.SSHLifecycleMaxEvents != 100000 || cfg.SSHLifecycleMaxEventsPerNode != 100000 {
		t.Fatalf("unexpected lifecycle defaults: %+v", cfg)
	}
	if err := applyEnvironment(&cfg, map[string]string{"TRAP_MAX_EVENTS": "200", "TRAP_MAX_NODES": "1"}); err != nil {
		t.Fatal(err)
	}
	if cfg.SSHLifecycleMaxEvents != 100000 || cfg.SSHLifecycleMaxEventsPerNode != 100000 {
		t.Fatal("ordinary events or node inventory changed lifecycle capacities")
	}
	if err := applyEnvironment(&cfg, map[string]string{
		"TRAP_SSH_LIFECYCLE_MAX_EVENTS": "200000", "TRAP_SSH_LIFECYCLE_MAX_EVENTS_PER_NODE": "40000",
	}); err != nil || cfg.Validate() != nil || cfg.SSHLifecycleMaxEvents != 200000 || cfg.SSHLifecycleMaxEventsPerNode != 40000 {
		t.Fatalf("explicit lifecycle capacities failed: %+v %v", cfg, err)
	}
	for _, invalid := range [][2]int{{0, 3}, {3, 0}, {3, 4}, {10000001, 3}} {
		cfg.SSHLifecycleMaxEvents, cfg.SSHLifecycleMaxEventsPerNode = invalid[0], invalid[1]
		if cfg.Validate() == nil {
			t.Fatalf("invalid capacities accepted: %v", invalid)
		}
	}
}

func TestLurePortsDefaultOffAndMustBeDistinct(t *testing.T) {
	cfg := Defaults()
	if cfg.RedisPort != 0 || cfg.FTPPort != 0 || cfg.MySQLPort != 0 || cfg.SMTPPort != 0 {
		t.Fatal("lure listeners must stay off until explicitly enabled")
	}
	if err := applyEnvironment(&cfg, map[string]string{"TRAP_REDIS_PORT": "6379", "TRAP_FTP_PORT": "2121"}); err != nil || cfg.Validate() != nil {
		t.Fatalf("valid lure ports rejected: %+v %v", cfg, err)
	}
	cfg.RedisPort = cfg.HTTPPort
	if cfg.Validate() == nil {
		t.Fatal("lure port colliding with HTTP was accepted")
	}
}

func TestNarrativeProfileValidation(t *testing.T) {
	cfg := Defaults()
	if cfg.NarrativeProfile != "" || cfg.Validate() != nil {
		t.Fatalf("default narrative profile should be empty and valid: %+v", cfg)
	}
	if err := applyEnvironment(&cfg, map[string]string{"TRAP_NARRATIVE_PROFILE": "ops-portal"}); err != nil || cfg.Validate() != nil {
		t.Fatalf("valid narrative profile rejected: %+v %v", cfg, err)
	}
	if err := applyEnvironment(&cfg, map[string]string{"TRAP_NARRATIVE_PROFILE": "bogus"}); err != nil {
		t.Fatal(err)
	}
	if cfg.Validate() == nil {
		t.Fatal("invalid narrative profile accepted")
	}
}

func TestPublicAILatencyValidation(t *testing.T) {
	cfg := Defaults()
	if cfg.PublicAILatencyMS != 0 || cfg.Validate() != nil {
		t.Fatalf("unexpected default publicai latency: %+v", cfg)
	}
	if err := applyEnvironment(&cfg, map[string]string{"TRAP_PUBLICAI_LATENCY_MS": "15000"}); err != nil || cfg.Validate() != nil || cfg.PublicAILatencyMS != 15000 {
		t.Fatalf("valid publicai latency rejected: %+v %v", cfg, err)
	}
	for _, invalid := range []int{-1, 15001} {
		cfg.PublicAILatencyMS = invalid
		if cfg.Validate() == nil {
			t.Fatalf("invalid publicai latency accepted: %d", invalid)
		}
	}
}
