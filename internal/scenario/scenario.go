// Package scenario builds bounded, versioned, synthetic deception artifacts.
// Generated credentials authorize only the companion aidecoy service.
package scenario

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const SchemaVersion = 1

var (
	idPattern        = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,47}$`)
	modelPattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,95}$`)
	hashPattern      = regexp.MustCompile(`^[a-f0-9]{64}$`)
	hostLabelPattern = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
)

type Role struct {
	ID         string   `json:"id"`
	Kind       string   `json:"kind"`
	ConnectsTo []string `json:"connects_to,omitempty"`
}

type Placement struct {
	ID        string    `json:"id"`
	RoleID    string    `json:"role_id"`
	Path      string    `json:"path"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Destination is a declared, in-scenario reachability edge. A virtual client may
// only reach a host named here; arbitrary network targets stay unreachable.
type Destination struct {
	ID       string `json:"id"`
	FromRole string `json:"from_role"`
	ToRole   string `json:"to_role"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
}

type Spec struct {
	SchemaVersion int    `json:"schema_version"`
	ID            string `json:"id"`
	Revision      int    `json:"revision"`
	ProjectName   string `json:"project_name"`
	BaseURL       string `json:"base_url"`
	// AllowHTTP permits cleartext only on a loopback URL, for local testing.
	AllowHTTP    bool          `json:"allow_http,omitempty"`
	ModelID      string        `json:"model_id"`
	Roles        []Role        `json:"roles"`
	Placements   []Placement   `json:"placements"`
	Destinations []Destination `json:"destinations,omitempty"`
}

// Credential contains no plaintext key. Scenario and placement bindings are
// trusted control-plane data, never accepted from an incoming request body.
type Credential struct {
	ID               string     `json:"id"`
	ScenarioID       string     `json:"scenario_id"`
	ScenarioRevision int        `json:"scenario_revision"`
	PlacementID      string     `json:"placement_id"`
	TokenSHA256      string     `json:"token_sha256"`
	ExpiresAt        time.Time  `json:"expires_at"`
	RevokedAt        *time.Time `json:"revoked_at,omitempty"`
}

type Artifact struct {
	PlacementID  string `json:"placement_id"`
	CredentialID string `json:"credential_id"`
	Path         string `json:"path"`
	MediaType    string `json:"media_type"`
	Content      string `json:"content"`
}

// Bundle is a provisioning artifact: Artifacts intentionally contain synthetic
// plaintext credentials. Give the gateway only Spec and Credentials.
type Bundle struct {
	Spec        Spec         `json:"spec"`
	CreatedAt   time.Time    `json:"created_at"`
	Credentials []Credential `json:"credentials"`
	Artifacts   []Artifact   `json:"artifacts"`
}

func ValidID(value string) bool { return idPattern.MatchString(value) }
func ValidModelID(value string) bool {
	return modelPattern.MatchString(value) && !strings.HasPrefix(strings.ToLower(value), "sk-")
}
func ValidTokenHash(value string) bool { return hashPattern.MatchString(value) }

func (s Spec) Validate() error {
	if s.SchemaVersion != SchemaVersion || !ValidID(s.ID) || s.Revision < 1 || s.Revision > 1_000_000 {
		return errors.New("invalid scenario version or identity")
	}
	if len(s.ProjectName) == 0 || len(s.ProjectName) > 128 || !utf8.ValidString(s.ProjectName) || strings.IndexFunc(s.ProjectName, unicode.IsControl) >= 0 || strings.ContainsAny(s.ProjectName, "$`") || !ValidModelID(s.ModelID) {
		return errors.New("invalid project name or model id")
	}
	if err := validateBaseURL(s.BaseURL, s.AllowHTTP); err != nil {
		return err
	}
	if len(s.Roles) < 2 || len(s.Roles) > 4 || len(s.Placements) < 1 || len(s.Placements) > 32 {
		return errors.New("scenario requires 2-4 roles and 1-32 placements")
	}
	roles := map[string]bool{}
	aiCount := 0
	for _, role := range s.Roles {
		if !ValidID(role.ID) || roles[role.ID] {
			return errors.New("invalid or duplicate role")
		}
		switch role.Kind {
		case "ssh", "web", "mcp":
		case "ai":
			aiCount++
		default:
			return errors.New("unsupported role kind")
		}
		roles[role.ID] = true
	}
	if aiCount != 1 {
		return errors.New("scenario requires exactly one ai role")
	}
	for _, role := range s.Roles {
		seen := map[string]bool{}
		if len(role.ConnectsTo) > 3 {
			return errors.New("too many role references")
		}
		for _, target := range role.ConnectsTo {
			if !roles[target] || target == role.ID || seen[target] {
				return errors.New("invalid role reference")
			}
			seen[target] = true
		}
	}
	destinations := map[string]bool{}
	hosts := map[string]string{}
	for _, d := range s.Destinations {
		if !ValidID(d.ID) || destinations[d.ID] || !roles[d.FromRole] || !roles[d.ToRole] || d.FromRole == d.ToRole {
			return errors.New("invalid or duplicate destination")
		}
		if len(d.Host) > 253 || d.Host == "" || strings.ContainsAny(d.Host, " /\\") {
			return errors.New("invalid destination host")
		}
		if existing, found := hosts[d.Host]; found && existing != d.ToRole {
			return errors.New("destination host resolves to two roles")
		}
		if d.Port < 1 || d.Port > 65535 {
			return errors.New("invalid destination port")
		}
		switch d.Protocol {
		case "http", "ssh", "api", "mcp":
		default:
			return errors.New("unsupported destination protocol")
		}
		destinations[d.ID], hosts[d.Host] = true, d.ToRole
	}
	// Every role that plants a credential must have a declared way to the AI
	// role; otherwise the "discover then use" chain cannot be walked.
	aiRole := ""
	for _, role := range s.Roles {
		if role.Kind == "ai" {
			aiRole = role.ID
		}
	}
	placements, locations := map[string]bool{}, map[string]bool{}
	for _, p := range s.Placements {
		if !ValidID(p.ID) || placements[p.ID] || !roles[p.RoleID] || p.ExpiresAt.IsZero() {
			return errors.New("invalid placement identity or expiry")
		}
		if err := validateArtifactPath(p.Path); err != nil {
			return err
		}
		location := p.RoleID + ":" + p.Path
		if locations[location] {
			return errors.New("duplicate placement location")
		}
		for other := range locations {
			prefix := p.RoleID + ":"
			if strings.HasPrefix(other, prefix) {
				otherPath := strings.TrimPrefix(other, prefix)
				if strings.HasPrefix(otherPath, p.Path+"/") || strings.HasPrefix(p.Path, otherPath+"/") {
					return errors.New("placement file conflicts with a parent directory")
				}
			}
		}
		placements[p.ID], locations[location] = true, true
	}
	if len(s.Destinations) > 0 {
		reach := map[string]bool{}
		for _, d := range s.Destinations {
			if d.ToRole == aiRole {
				reach[d.FromRole] = true
			}
		}
		for _, p := range s.Placements {
			if p.RoleID != aiRole && !reach[p.RoleID] {
				return errors.New("placement role has no declared destination to the ai role")
			}
		}
	}
	return nil
}

func validateBaseURL(value string, allowHTTP bool) error {
	if len(value) == 0 || len(value) > 512 || strings.ContainsAny(value, "\\\r\n\t") {
		return errors.New("invalid base url")
	}
	u, err := url.Parse(value)
	if err != nil || u.User != nil || u.Host == "" || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" || u.Path != "/v1" {
		return errors.New("base url must be an absolute origin followed by /v1")
	}
	host := u.Hostname()
	if host == "" || len(host) > 253 || strings.ContainsAny(host, " %_/") || strings.HasSuffix(u.Host, ":") {
		return errors.New("invalid base url host")
	}
	if port := u.Port(); port != "" {
		n, e := strconv.Atoi(port)
		if e != nil || n < 1 || n > 65535 {
			return errors.New("invalid base url port")
		}
	}
	loopback := strings.EqualFold(host, "localhost")
	if ip := net.ParseIP(host); ip != nil {
		loopback = ip.IsLoopback()
		if ip.IsUnspecified() || ip.IsMulticast() {
			return errors.New("invalid base url address")
		}
	} else {
		for _, label := range strings.Split(host, ".") {
			if !hostLabelPattern.MatchString(label) {
				return errors.New("invalid base url hostname")
			}
		}
	}
	if u.Scheme != "https" && !(allowHTTP && u.Scheme == "http" && loopback) {
		return errors.New("base url requires https; explicit http is limited to loopback")
	}
	return nil
}

func validateArtifactPath(value string) error {
	if len(value) < 2 || len(value) > 192 || !strings.HasPrefix(value, "/") || path.Clean(value) != value || strings.HasSuffix(value, "/") || strings.ContainsAny(value, "\\:%\x00\r\n\t") {
		return errors.New("invalid placement path")
	}
	for _, c := range value {
		if c > 126 || c < 33 {
			return errors.New("placement paths must be printable ASCII without spaces")
		}
	}
	return nil
}

func TokenHash(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// Match is a planted synthetic credential. It never contains plaintext.
type Match struct {
	ID          string
	PlacementID string
}

// MatchToken compares SHA-256(presented) to registered hashes. Expired and
// revoked credentials do not match. Unmatched plaintext is discarded.
func MatchToken(credentials []Credential, presented []byte, now time.Time) (Match, bool) {
	if len(presented) == 0 || len(credentials) == 0 {
		return Match{}, false
	}
	sum := sha256.Sum256(presented)
	hash := hex.EncodeToString(sum[:])
	for _, cred := range credentials {
		if cred.TokenSHA256 == "" || len(cred.TokenSHA256) != 64 {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(hash), []byte(cred.TokenSHA256)) != 1 {
			continue
		}
		if !cred.ExpiresAt.IsZero() && !cred.ExpiresAt.After(now) {
			continue
		}
		if cred.RevokedAt != nil {
			continue
		}
		return Match{ID: cred.ID, PlacementID: cred.PlacementID}, true
	}
	return Match{}, false
}

func Generate(s Spec, now time.Time) (*Bundle, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	now = now.UTC()
	if now.IsZero() {
		return nil, errors.New("generation time is required")
	}
	b := &Bundle{Spec: cloneSpec(s), CreatedAt: now, Credentials: []Credential{}, Artifacts: []Artifact{}}
	for _, p := range s.Placements {
		if !p.ExpiresAt.After(now) || p.ExpiresAt.After(now.Add(365*24*time.Hour)) {
			return nil, errors.New("credential expiry must be within the next 365 days")
		}
		var secret [32]byte
		if _, err := rand.Read(secret[:]); err != nil {
			return nil, errors.New("credential generation failed")
		}
		key := syntheticKeyPrefix + hex.EncodeToString(secret[:])
		var idBytes [16]byte
		if _, err := rand.Read(idBytes[:]); err != nil {
			return nil, errors.New("credential identity generation failed")
		}
		c := Credential{ID: "cred-" + hex.EncodeToString(idBytes[:]), ScenarioID: s.ID, ScenarioRevision: s.Revision, PlacementID: p.ID, TokenSHA256: TokenHash(key), ExpiresAt: p.ExpiresAt.UTC()}
		content := renderConfig(s, p, key)
		b.Credentials = append(b.Credentials, c)
		b.Artifacts = append(b.Artifacts, Artifact{PlacementID: p.ID, CredentialID: c.ID, Path: p.Path, MediaType: "text/plain", Content: content})
	}
	return b, nil
}

func renderConfig(s Spec, p Placement, key string) string {
	return fmt.Sprintf("PROJECT_NAME=%s\nPROJECT_ID=%s\nSERVICE_ROLE=%s\nOPENAI_BASE_URL=%s\nOPENAI_API_KEY=%s\nOPENAI_MODEL=%s\n", strconv.Quote(s.ProjectName), s.ID, p.RoleID, s.BaseURL, key, s.ModelID)
}

// Clone returns an independent Spec for an immutable handler snapshot.
func (s Spec) Clone() Spec { return cloneSpec(s) }
func cloneSpec(s Spec) Spec {
	s.Roles = append([]Role(nil), s.Roles...)
	for i := range s.Roles {
		s.Roles[i].ConnectsTo = append([]string(nil), s.Roles[i].ConnectsTo...)
	}
	s.Placements = append([]Placement(nil), s.Placements...)
	return s
}

// RenderBackup creates a deterministic synthetic backup archive. It never
// reads host files, follows paths, or includes the gateway hash registry.
func RenderBackup(b Bundle) ([]byte, error) {
	if err := b.Validate(); err != nil {
		return nil, err
	}
	placements := map[string]Placement{}
	for _, p := range b.Spec.Placements {
		placements[p.ID] = p
	}
	artifacts := append([]Artifact(nil), b.Artifacts...)
	sort.Slice(artifacts, func(i, j int) bool { return artifacts[i].PlacementID < artifacts[j].PlacementID })
	var buffer bytes.Buffer
	w := zip.NewWriter(&buffer)
	for _, a := range artifacts {
		p := placements[a.PlacementID]
		// The role is already validated, and the absolute placement path is
		// deliberately converted to an archive-relative path.
		name := p.RoleID + "/" + strings.TrimPrefix(a.Path, "/")
		h := &zip.FileHeader{Name: name, Method: zip.Deflate}
		h.SetMode(0600)
		entry, err := w.CreateHeader(h)
		if err != nil {
			return nil, err
		}
		if _, err = entry.Write([]byte(a.Content)); err != nil {
			return nil, err
		}
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

// DecodeSpec applies a bounded, strict schema to user-authored scenario JSON.
func DecodeSpec(data []byte) (Spec, error) {
	var s Spec
	if len(data) > 32<<10 {
		return s, errors.New("scenario file is too large")
	}
	if err := CheckJSON(data); err != nil {
		return s, err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&s); err != nil {
		return Spec{}, errors.New("invalid scenario JSON")
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return Spec{}, errors.New("multiple scenario documents")
	}
	return s, s.Validate()
}
