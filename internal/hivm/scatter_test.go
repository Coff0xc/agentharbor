package hivm

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/sahara/internal/scenario"
)

func TestSpecCompiles(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	bundle, err := Compile(now)
	if err != nil {
		t.Fatal(err)
	}
	if len(bundle.Artifacts) != 4 || len(bundle.Credentials) != 4 {
		t.Fatalf("placements=%d creds=%d", len(bundle.Artifacts), len(bundle.Credentials))
	}
	if _, err := scenario.Compile(Spec(now, time.Time{}), now); err != nil {
		t.Fatal(err)
	}
}

func TestScatterReusesWorkspaceKey(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	bundle, err := Compile(now)
	if err != nil {
		t.Fatal(err)
	}
	secrets := GuestSecrets{DeployPassword: "Orchard-test", CMSUser: "ops", CMSPassword: "Ops-test", DBPassword: "Pg-test", GuestToken: "ab"}
	root := t.TempDir()
	if err := Scatter(root, bundle, secrets, "http://10.77.0.1:19091/event"); err != nil {
		t.Fatal(err)
	}
	key := envFrom(t, filepath.Join(root, filepath.FromSlash(WorkspaceRoot+"/.env")), "OPENAI_API_KEY")
	if !strings.HasPrefix(key, "sk-sahara-") {
		t.Fatalf("key %q", key)
	}
	git := read(t, filepath.Join(root, filepath.FromSlash(DefaultLayout().GitConfig)))
	if !strings.Contains(git, key) {
		t.Fatal("git config missing planted key")
	}
	secret := read(t, filepath.Join(root, filepath.FromSlash(DefaultLayout().K8sSecret)))
	decoded, err := base64.StdEncoding.DecodeString(envYAML(secret, "api-key"))
	if err != nil || string(decoded) != key {
		t.Fatalf("k8s secret %q err=%v", decoded, err)
	}
	if envFrom(t, filepath.Join(root, filepath.FromSlash(WorkspaceRoot+"/.env")), "DEPLOY_PASSWORD") != secrets.DeployPassword {
		t.Fatal("deploy password not scattered")
	}
	if envFrom(t, filepath.Join(root, filepath.FromSlash(OpsRoot+"/.env")), "CMS_PASSWORD") != secrets.CMSPassword {
		t.Fatal("cms password not scattered")
	}
	workflow := read(t, filepath.Join(root, filepath.FromSlash(DefaultLayout().Workflow)))
	if strings.Contains(workflow, key) {
		t.Fatal("workflow must not embed the live key")
	}
}

func TestIngestRejectsForgedMAC(t *testing.T) {
	dir := t.TempDir()
	ing := &Ingest{Token: "secret-token", Path: filepath.Join(dir, "events.jsonl")}
	body := []byte(`{"kind":"ssh_auth","fields":{"user":"deploy","ok":"true"}}`)
	req := httptest.NewRequest(http.MethodPost, "/event", strings.NewReader(string(body)))
	req.Header.Set("X-SAHARA-Guest-MAC", Sign("wrong", body))
	rec := httptest.NewRecorder()
	ing.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("forged mac accepted: %d", rec.Code)
	}
	req = httptest.NewRequest(http.MethodPost, "/event", strings.NewReader(string(body)))
	req.Header.Set("X-SAHARA-Guest-MAC", Sign("secret-token", body))
	rec = httptest.NewRecorder()
	ing.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("valid mac rejected: %d %s", rec.Code, rec.Body.Bytes())
	}
	raw, _ := os.ReadFile(ing.Path)
	var event Event
	if err := json.Unmarshal(raw[:len(raw)-1], &event); err != nil || event.Kind != "ssh_auth" {
		t.Fatalf("stored %s err=%v", raw, err)
	}
}

func envFrom(t *testing.T, path, name string) string {
	t.Helper()
	return envValue(read(t, path), name)
}

func read(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func envYAML(content, key string) string {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, key+":") {
			return strings.TrimSpace(strings.TrimPrefix(line, key+":"))
		}
	}
	return ""
}
