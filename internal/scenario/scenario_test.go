package scenario

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"
)

func TestMatchTokenIgnoresExpiredAndUnmatchedSecrets(t *testing.T) {
	key := syntheticKeyPrefix + strings.Repeat("ab", 32)
	creds := []Credential{{
		ID: "cred-1", PlacementID: "place-ssh", TokenSHA256: TokenHash(key),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}}
	match, ok := MatchToken(creds, []byte(key), time.Now().UTC())
	if !ok || match.ID != "cred-1" || match.PlacementID != "place-ssh" {
		t.Fatalf("planted match=%+v ok=%v", match, ok)
	}
	if _, ok := MatchToken(creds, []byte("other-value"), time.Now().UTC()); ok {
		t.Fatal("unmatched secret was accepted")
	}
	if _, ok := MatchToken(creds, []byte(key), time.Now().UTC().Add(2*time.Hour)); ok {
		t.Fatal("expired secret was accepted")
	}
}

func testSpec() Spec {
	return Spec{SchemaVersion: 1, ID: "acme", Revision: 1, ProjectName: "Acme Lab", BaseURL: "https://api.example.test/v1", ModelID: "assistant-v1", Roles: []Role{{ID: "portal", Kind: "web", ConnectsTo: []string{"models"}}, {ID: "models", Kind: "ai"}}, Placements: []Placement{{ID: "portal-config", RoleID: "portal", Path: "/srv/app/.env", ExpiresAt: time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)}, {ID: "portal-old-config", RoleID: "portal", Path: "/srv/app/.env.old", ExpiresAt: time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)}}}
}

func TestGenerateSeparateKeysAndSafeBackup(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	b, err := Generate(testSpec(), now)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Credentials) != 2 || b.Credentials[0].TokenSHA256 == b.Credentials[1].TokenSHA256 {
		t.Fatal("placements share a key")
	}
	for i, a := range b.Artifacts {
		var key string
		for line := range strings.SplitSeq(a.Content, "\n") {
			if strings.HasPrefix(line, "OPENAI_API_KEY=") {
				key = strings.TrimPrefix(line, "OPENAI_API_KEY=")
			}
		}
		if len(key) != len(syntheticKeyPrefix)+64 || TokenHash(key) != b.Credentials[i].TokenSHA256 {
			t.Fatal("invalid rendered credential")
		}
		registryJSON, _ := json.Marshal(b.Credentials)
		if bytes.Contains(registryJSON, []byte(key)) {
			t.Fatal("hash registry contains plaintext")
		}
	}
	data, err := RenderBackup(*b)
	if err != nil {
		t.Fatal(err)
	}
	again, err := RenderBackup(*b)
	if err != nil || !bytes.Equal(data, again) {
		t.Fatal("backup is not deterministic")
	}
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	if len(z.File) != 2 {
		t.Fatal("wrong backup count")
	}
	for _, f := range z.File {
		if strings.HasPrefix(f.Name, "/") || strings.Contains(f.Name, "..") || strings.Contains(f.Name, "\\") {
			t.Fatalf("unsafe archive name %q", f.Name)
		}
		r, _ := f.Open()
		body, _ := io.ReadAll(r)
		r.Close()
		if !bytes.Contains(body, []byte("OPENAI_BASE_URL=https://api.example.test/v1")) {
			t.Fatal("missing shared base url")
		}
	}
	b.Artifacts[0].Path = "/../host-secret"
	if _, err := RenderBackup(*b); err == nil {
		t.Fatal("accepted path substitution")
	}
}

func TestSpecValidation(t *testing.T) {
	cases := map[string]func(*Spec){
		"schema":                       func(s *Spec) { s.SchemaVersion = 2 },
		"id":                           func(s *Spec) { s.ID = "../scene" },
		"model":                        func(s *Spec) { s.ModelID = "sk-privatekey" },
		"name-newline":                 func(s *Spec) { s.ProjectName = "x\nAPI_KEY=x" },
		"name-substitution":            func(s *Spec) { s.ProjectName = "$(curl attacker)" },
		"name-backtick":                func(s *Spec) { s.ProjectName = "`id`" },
		"userinfo":                     func(s *Spec) { s.BaseURL = "https://user:secret@example.test/v1" },
		"query":                        func(s *Spec) { s.BaseURL += "?url=http://other" },
		"fragment":                     func(s *Spec) { s.BaseURL += "#fragment" },
		"encoded-path":                 func(s *Spec) { s.BaseURL = "https://example.test/%76%31" },
		"wrong-path":                   func(s *Spec) { s.BaseURL = "https://example.test/v1/" },
		"http-public":                  func(s *Spec) { s.BaseURL = "http://example.test/v1"; s.AllowHTTP = true },
		"http-implicit":                func(s *Spec) { s.BaseURL = "http://127.0.0.1/v1" },
		"wildcard":                     func(s *Spec) { s.BaseURL = "https://0.0.0.0/v1" },
		"port":                         func(s *Spec) { s.BaseURL = "https://example.test:65536/v1" },
		"too-few-roles":                func(s *Spec) { s.Roles = s.Roles[:1] },
		"duplicate-role":               func(s *Spec) { s.Roles[1].ID = s.Roles[0].ID },
		"unknown-reference":            func(s *Spec) { s.Roles[0].ConnectsTo = []string{"missing"} },
		"self-reference":               func(s *Spec) { s.Roles[0].ConnectsTo = []string{"portal"} },
		"duplicate-reference":          func(s *Spec) { s.Roles[0].ConnectsTo = []string{"models", "models"} },
		"placement-role":               func(s *Spec) { s.Placements[0].RoleID = "missing" },
		"duplicate-placement":          func(s *Spec) { s.Placements[1].ID = s.Placements[0].ID },
		"duplicate-location":           func(s *Spec) { s.Placements[1].Path = s.Placements[0].Path },
		"traversal":                    func(s *Spec) { s.Placements[0].Path = "/srv/../secret" },
		"backslash":                    func(s *Spec) { s.Placements[0].Path = "/srv\\secret" },
		"encoded-traversal":            func(s *Spec) { s.Placements[0].Path = "/%2e%2e/secret" },
		"relative":                     func(s *Spec) { s.Placements[0].Path = "srv/secret" },
		"parent-file-conflict":         func(s *Spec) { s.Placements[0].Path = "/srv/lure"; s.Placements[1].Path = "/srv/lure/config" },
		"reverse-parent-file-conflict": func(s *Spec) { s.Placements[0].Path = "/srv/lure/config"; s.Placements[1].Path = "/srv/lure" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			s := testSpec()
			mutate(&s)
			if err := s.Validate(); err == nil {
				t.Fatal("accepted invalid scenario")
			}
		})
	}
	s := testSpec()
	s.BaseURL = "http://127.0.0.1:8080/v1"
	s.AllowHTTP = true
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestStrictDecodeAndExpiry(t *testing.T) {
	s := testSpec()
	data, _ := json.Marshal(s)
	if _, err := DecodeSpec(data); err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{append(append([]byte{}, data...), []byte(" garbage")...), append(append([]byte{}, data...), data...), []byte(`{"id":"a","ID":"b"}`), []byte(`{"stream":false,"ſtream":true}`), []byte(`{"key":1,"Key":2}`), []byte(`{"nested":{"x":1,"x":2}}`), []byte(strings.Repeat("[", 34) + "0" + strings.Repeat("]", 34))} {
		if err := CheckJSON(raw); err == nil {
			t.Fatal("accepted ambiguous JSON")
		}
	}
	if _, err := Generate(s, s.Placements[0].ExpiresAt); err == nil {
		t.Fatal("accepted expired placement")
	}
	s.Placements[0].ExpiresAt = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, err := Generate(s, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)); err == nil {
		t.Fatal("accepted excessive lifetime")
	}
}
