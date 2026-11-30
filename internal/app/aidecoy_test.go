package app

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/aidecoy"
	"github.com/Coff0xc/agentharbor/internal/persona"
	"github.com/Coff0xc/agentharbor/internal/scenario"
	"github.com/Coff0xc/agentharbor/internal/sensor"
	"github.com/Coff0xc/agentharbor/internal/terminal"
)

func appScenarioSpec(now time.Time, secondSSH bool) scenario.Spec {
	spec := scenario.Spec{
		SchemaVersion: 1, ID: "workshop", Revision: 2, ProjectName: "Workshop", BaseURL: "https://api.example.test/v1", ModelID: "assistant-v1",
		Roles: []scenario.Role{{ID: "bastion", Kind: "ssh", ConnectsTo: []string{"models"}}, {ID: "portal", Kind: "web", ConnectsTo: []string{"models"}}, {ID: "models", Kind: "ai"}},
		Placements: []scenario.Placement{
			{ID: "bastion-config", RoleID: "bastion", Path: "/srv/app/.env", ExpiresAt: now.Add(24 * time.Hour)},
			{ID: "portal-config", RoleID: "portal", Path: "/web-only.env", ExpiresAt: now.Add(24 * time.Hour)},
		},
	}
	if secondSSH {
		spec.Roles = append(spec.Roles, scenario.Role{ID: "maintenance", Kind: "ssh", ConnectsTo: []string{"models"}})
		spec.Placements = append(spec.Placements, scenario.Placement{ID: "maintenance-config", RoleID: "maintenance", Path: "/srv/app/.env", ExpiresAt: now.Add(24 * time.Hour)})
	}
	return spec
}

func saveAppScenarioJSON(t *testing.T, file string, value any) {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func appArtifactKey(t *testing.T, artifact scenario.Artifact) string {
	t.Helper()
	for line := range strings.SplitSeq(artifact.Content, "\n") {
		if key, found := strings.CutPrefix(line, "OPENAI_API_KEY="); found {
			return key
		}
	}
	t.Fatal("generated artifact has no synthetic key")
	return ""
}

func TestScenarioCLIProducesBoundArtifactsAndRefusesOverwrite(t *testing.T) {
	root := t.TempDir()
	specPath, output := filepath.Join(root, "input.json"), filepath.Join(root, "generated")
	saveAppScenarioJSON(t, specPath, appScenarioSpec(time.Now(), false))
	args := []string{"scenario", "generate", "--spec", specPath, "--output", output}
	var stdout, stderr bytes.Buffer
	if err := Run(context.Background(), args, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	bundle, err := scenario.LoadBundle(filepath.Join(output, "bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	gateway, err := scenario.LoadGateway(filepath.Join(output, "gateway.json"))
	if err != nil {
		t.Fatal(err)
	}
	registry, err := aidecoy.NewRegistry(gateway.Spec, gateway.Credentials)
	if err != nil {
		t.Fatal(err)
	}
	registryBytes, err := os.ReadFile(filepath.Join(output, "gateway.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, artifact := range bundle.Artifacts {
		key := appArtifactKey(t, artifact)
		credential, accepted := registry.Authenticate(key, time.Now())
		if !accepted || credential.ID != artifact.CredentialID || credential.PlacementID != artifact.PlacementID {
			t.Fatalf("generated gateway and placement disagree: %+v", credential)
		}
		if bytes.Contains(registryBytes, []byte(key)) || strings.Contains(stdout.String()+stderr.String(), key) {
			t.Fatal("plaintext key escaped provisioning artifacts")
		}
	}
	zipBytes, err := os.ReadFile(filepath.Join(output, "configuration-backup.zip"))
	if err != nil {
		t.Fatal(err)
	}
	archive, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil || len(archive.File) != len(bundle.Artifacts) {
		t.Fatalf("invalid backup archive: %v", err)
	}
	for _, file := range archive.File {
		if strings.HasPrefix(file.Name, "/") || strings.Contains(file.Name, "..") || strings.Contains(file.Name, "gateway.json") {
			t.Fatalf("unsafe backup entry %q", file.Name)
		}
		r, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(r)
		r.Close()
		if err != nil || !bytes.Contains(body, []byte("OPENAI_BASE_URL="+bundle.Spec.BaseURL)) {
			t.Fatalf("backup is not usable synthetic configuration: %v", err)
		}
	}
	snapshot := map[string][]byte{}
	for _, name := range []string{"spec.json", "bundle.json", "gateway.json", "configuration-backup.zip"} {
		path := filepath.Join(output, name)
		snapshot[name], err = os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
			t.Fatalf("provisioning file is not private: %s %v", name, info.Mode())
		}
	}
	if err := Run(context.Background(), args, &stdout, &stderr); err == nil {
		t.Fatal("scenario command overwrote an existing output directory")
	}
	for name, before := range snapshot {
		after, err := os.ReadFile(filepath.Join(output, name))
		if err != nil || !bytes.Equal(before, after) {
			t.Fatalf("failed rerun changed %s: %v", name, err)
		}
	}
	plain := filepath.Join(root, "existing-file")
	if err := os.WriteFile(plain, []byte("keep this file"), 0600); err != nil {
		t.Fatal(err)
	}
	args[len(args)-1] = plain
	if err := Run(context.Background(), args, &stdout, &stderr); err == nil {
		t.Fatal("scenario command replaced an existing file")
	}
	if raw, err := os.ReadFile(plain); err != nil || string(raw) != "keep this file" {
		t.Fatal("existing output file changed")
	}
}

func TestScenarioCLIRejectsInvalidSpecBeforeCreatingOutput(t *testing.T) {
	spec := appScenarioSpec(time.Now(), false)
	raw, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	unknown := append(append([]byte{}, raw[:len(raw)-1]...), []byte(`,"unknown_option":true}`)...)
	duplicate := append(append([]byte{}, raw[:len(raw)-1]...), []byte(`,"ID":"other"}`)...)
	for name, input := range map[string][]byte{"unknown-field": unknown, "duplicate-id": duplicate, "trailing": append(append([]byte{}, raw...), []byte("{}")...), "oversized": []byte(strings.Repeat(" ", 256<<10+1))} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			specPath, output := filepath.Join(root, "spec.json"), filepath.Join(root, "output")
			if err := os.WriteFile(specPath, input, 0600); err != nil {
				t.Fatal(err)
			}
			if err := runScenario([]string{"generate", "--spec", specPath, "--output", output}, io.Discard, io.Discard); err == nil {
				t.Fatal("invalid scenario accepted")
			}
			if _, err := os.Stat(output); !os.IsNotExist(err) {
				t.Fatalf("invalid spec created partial output: %v", err)
			}
		})
	}
}

func TestTerminalScenarioSelectsOneRoleAndKeepsVirtualTreesIsolated(t *testing.T) {
	now := time.Now()
	bundle, err := scenario.Generate(appScenarioSpec(now, true), now)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "bundle.json")
	saveAppScenarioJSON(t, path, bundle)
	scene := persona.FromSeed(strings.Repeat("a", 64), 2222, 8080)
	first, second := &sensor.Runtime{Persona: scene}, &sensor.Runtime{Persona: scene}
	if _, err := loadTerminalScenario(first, path, ""); err == nil {
		t.Fatal("ambiguous SSH roles were silently merged")
	}
	for _, invalid := range []string{"portal", "models", "missing"} {
		if _, err := loadTerminalScenario(first, path, invalid); err == nil {
			t.Fatalf("non-SSH/unknown role %q accepted", invalid)
		}
	}
	if _, err := loadTerminalScenario(first, path, "bastion"); err != nil {
		t.Fatal(err)
	}
	if _, err := loadTerminalScenario(second, path, "maintenance"); err != nil {
		t.Fatal(err)
	}
	firstTree, secondTree := terminal.NewTree(first.Persona), terminal.NewTree(second.Persona)
	firstContent, err := firstTree.Read("/srv/app/.env")
	if err != nil || firstContent != bundle.Artifacts[0].Content {
		t.Fatalf("wrong bastion artifact: %v", err)
	}
	secondContent, err := secondTree.Read("/srv/app/.env")
	if err != nil || secondContent != bundle.Artifacts[2].Content || secondContent == firstContent {
		t.Fatalf("roles shared or overwrote credentials: %v", err)
	}
	for _, tree := range []*terminal.VirtualTree{firstTree, secondTree} {
		if _, err := tree.Read("/web-only.env"); err == nil {
			t.Fatal("web placement leaked into SSH role")
		}
		if err := tree.Write("/srv/app/.env", "overwrite", "root", false); err == nil {
			t.Fatal("attacker overwrote base scenario artifact")
		}
	}
	if err := firstTree.Write("/tmp/session-state", "first session", "root", false); err != nil {
		t.Fatal(err)
	}
	if _, err := secondTree.Read("/tmp/session-state"); err == nil {
		t.Fatal("virtual mutation leaked to another role")
	}
	freshTree := terminal.NewTree(first.Persona)
	if _, err := freshTree.Read("/tmp/session-state"); err == nil {
		t.Fatal("virtual mutation leaked to another session")
	}
	firstTree.Files["/srv/app/.env"] = "local map mutation"
	if got, err := freshTree.Read("/srv/app/.env"); err != nil || got != firstContent {
		t.Fatal("new session shares a mutable artifact map")
	}
	encoded, err := json.Marshal(first.Persona)
	if err != nil || bytes.Contains(encoded, []byte(appArtifactKey(t, bundle.Artifacts[0]))) {
		t.Fatal("persona JSON leaked scenario credentials")
	}
	hostSecret := filepath.Join(t.TempDir(), "host-private.txt")
	if err := os.WriteFile(hostSecret, []byte("host-only-secret-sentinel"), 0600); err != nil {
		t.Fatal(err)
	}
	shell := terminal.NewShell(first.Persona, freshTree, "root", nil)
	result := shell.Execute(context.Background(), "cat "+filepath.ToSlash(hostSecret))
	if result.Status == 0 || strings.Contains(result.Stdout, "host-only-secret-sentinel") {
		t.Fatal("virtual tree opened a host file")
	}
}

func TestTerminalScenarioAutoSelectAndInvalidBundlePreservesLoadedFiles(t *testing.T) {
	now := time.Now()
	bundle, err := scenario.Generate(appScenarioSpec(now, false), now)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "bundle.json")
	saveAppScenarioJSON(t, file, bundle)
	runtime := &sensor.Runtime{Persona: persona.FromSeed(strings.Repeat("b", 64), 2222, 8080)}
	if _, err := loadTerminalScenario(runtime, file, ""); err != nil {
		t.Fatal(err)
	}
	before := runtime.Persona.ExtraFiles["/srv/app/.env"]
	if before != bundle.Artifacts[0].Content {
		t.Fatal("single SSH role was not selected")
	}
	bundle.Artifacts[0].CredentialID = bundle.Artifacts[1].CredentialID
	saveAppScenarioJSON(t, file, bundle)
	if _, err := loadTerminalScenario(runtime, file, "bastion"); err == nil {
		t.Fatal("cross-bound credential artifact accepted")
	}
	if runtime.Persona.ExtraFiles["/srv/app/.env"] != before {
		t.Fatal("failed reload replaced valid virtual artifacts")
	}
}

func TestTerminalScenarioRejectsVirtualDirectoryAndParentFileConflicts(t *testing.T) {
	for _, conflict := range []string{"/tmp", "/root", "/etc/hostname/child"} {
		t.Run(conflict, func(t *testing.T) {
			now := time.Now()
			spec := appScenarioSpec(now, false)
			spec.Placements[0].Path = conflict
			bundle, err := scenario.Generate(spec, now)
			if err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(t.TempDir(), "bundle.json")
			saveAppScenarioJSON(t, file, bundle)
			runtime := &sensor.Runtime{Persona: persona.FromSeed(strings.Repeat("c", 64), 2222, 8080)}
			if _, err := loadTerminalScenario(runtime, file, "bastion"); err == nil {
				t.Fatalf("unreadable virtual placement %q accepted", conflict)
			}
		})
	}
}

func TestTrustedProxyRequestRejectsSpoofingAndAmbiguousSources(t *testing.T) {
	for _, test := range []struct {
		name, remote, trusted string
		xff                   []string
		want                  string
		accepted              bool
	}{
		{"direct-spoof", "192.0.2.10:9", "172.30.4.1", []string{"203.0.113.9"}, "192.0.2.10:9", true},
		{"no-proxy-configured", "172.30.4.1:9", "", []string{"203.0.113.9"}, "172.30.4.1:9", true},
		{"untrusted-malformed-ignored", "192.0.2.10:9", "172.30.4.1", []string{"not an IP", "203.0.113.9"}, "192.0.2.10:9", true},
		{"trusted-v4", "172.30.4.1:9", "172.30.4.1", []string{"203.0.113.9"}, "203.0.113.9:0", true},
		{"trusted-v6", "[2001:db8::1]:9", "2001:db8::1", []string{"2001:db8::99"}, "[2001:db8::99]:0", true},
		{"equivalent-v6", "[2001:db8::1]:9", "2001:0db8:0:0:0:0:0:1", []string{"203.0.113.9"}, "203.0.113.9:0", true},
		{"mapped-proxy", "[::ffff:172.30.4.1]:9", "172.30.4.1", []string{"203.0.113.9"}, "203.0.113.9:0", true},
		{"missing", "172.30.4.1:9", "172.30.4.1", nil, "", false},
		{"multiple", "172.30.4.1:9", "172.30.4.1", []string{"203.0.113.9", "192.0.2.8"}, "", false},
		{"chain", "172.30.4.1:9", "172.30.4.1", []string{"203.0.113.9, 192.0.2.8"}, "", false},
		{"hostname", "172.30.4.1:9", "172.30.4.1", []string{"attacker.example"}, "", false},
		{"port", "172.30.4.1:9", "172.30.4.1", []string{"203.0.113.9:90"}, "", false},
		{"unspecified", "172.30.4.1:9", "172.30.4.1", []string{"0.0.0.0"}, "", false},
		{"multicast", "172.30.4.1:9", "172.30.4.1", []string{"ff02::1"}, "", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
			r.RemoteAddr = test.remote
			for _, value := range test.xff {
				r.Header.Add("X-Forwarded-For", value)
			}
			got, accepted := trustedProxyRequest(r, test.trusted)
			if accepted != test.accepted {
				t.Fatalf("proxy acceptance=%v want=%v", accepted, test.accepted)
			}
			if accepted && (got == nil || got.RemoteAddr != test.want) {
				t.Fatalf("source=%v want=%s", got, test.want)
			}
			if accepted && got.RemoteAddr != r.RemoteAddr && got.Header.Get("X-Forwarded-For") != "" {
				t.Fatal("consumed forwarded header left downstream")
			}
			if r.RemoteAddr != test.remote || len(r.Header.Values("X-Forwarded-For")) != len(test.xff) {
				t.Fatal("proxy normalization mutated the original request")
			}
		})
	}
}

func TestProxySourceIsTheRecordedPeerAndCannotBeOverriddenByForwardedHeaders(t *testing.T) {
	now := time.Now()
	bundle, err := scenario.Generate(appScenarioSpec(now, false), now)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := aidecoy.NewRegistry(bundle.Spec, bundle.Credentials)
	if err != nil {
		t.Fatal(err)
	}
	var events []aidecoy.Event
	handler, err := aidecoy.NewHandler(aidecoy.Config{Scenario: bundle.Spec, Credentials: registry, Recorder: aidecoy.RecorderFunc(func(_ context.Context, event aidecoy.Event) error { events = append(events, event); return nil })})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ remote, want string }{{"192.0.2.10:9", "192.0.2.10"}, {"172.30.4.1:9", "203.0.113.9"}} {
		r := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
		r.RemoteAddr = test.remote
		r.Header.Set("Authorization", "Bearer "+appArtifactKey(t, bundle.Artifacts[0]))
		r.Header.Set("X-Forwarded-For", "203.0.113.9")
		r.Header.Set("X-Real-IP", "198.51.100.77")
		r.Header.Set("Forwarded", "for=198.51.100.77;proto=https")
		normalized, ok := trustedProxyRequest(r, "172.30.4.1")
		if !ok {
			t.Fatal("valid request rejected")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, normalized)
		if w.Code != http.StatusOK || len(events) == 0 || events[len(events)-1].PeerIP != test.want {
			t.Fatalf("recorded source was spoofed: status=%d events=%+v", w.Code, events)
		}
	}
}
