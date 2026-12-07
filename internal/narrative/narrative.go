// Package narrative renders bounded, zero-hack-back multi-step web decoy
// chains derived from the node Persona and optional scenario Bundle.
package narrative

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"unicode"

	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/persona"
	"github.com/Coff0xc/agentharbor/internal/scenario"
)

const ProfileOpsPortal = "ops-portal"

var (
	validRoles     = map[string]bool{"guest": true, "partner": true, "staff": true, "ops": true}
	validAudiences = map[string]bool{"public": true, "partner": true, "staff": true, "ops": true}
	roleAudiences  = map[string]map[string]bool{
		"guest":   {"public": true},
		"partner": {"public": true, "partner": true},
		"staff":   {"public": true, "partner": true, "staff": true},
		"ops":     {"public": true, "partner": true, "staff": true, "ops": true},
	}
	audienceMinRole = map[string]string{
		"public":  "guest",
		"partner": "partner",
		"staff":   "staff",
		"ops":     "ops",
	}
)

// Config configures deterministic narrative rendering for one HTTP sensor.
type Config struct {
	Profile    string
	Persona    persona.Persona
	MCPEnabled bool
	Bundle     *scenario.Bundle
	RoleID     string
}

// Match holds a deterministic HTTP response and bounded telemetry metadata.
type Match struct {
	Status             int
	ContentType        string
	CacheControl       string
	Body               string
	Target             model.Target
	Signals            []model.Signal
	Stage              string
	Role               string
	Audience           string
	DisclosedPlacement string
	RedactBody         bool
}

type disclosedCred struct {
	PlacementID  string
	CredentialID string
	RoleID       string
	APIKey       string
	BaseURL      string
	ModelID      string
	Path         string
}

// Pack serves a deterministic, zero-hack-back narrative web surface.
type Pack struct {
	profile       string
	serviceSlug   string
	title         string
	roleHeader    string
	cssPath       string
	jsPath        string
	sourceMapPath string
	cssBody       string
	jsBody        string
	sourceMapBody string
	htmlBody      string
	robotsBody    string
	openAPIBody   string
	announcements []announcement
	runbooksBody  string
	primaryCred   disclosedCred
	secondaryCred disclosedCred
}

type announcement struct {
	ID        int      `json:"id"`
	Audiences []string `json:"audiences"`
	Published string   `json:"published"`
	Title     string   `json:"title"`
	Body      string   `json:"body"`
}

// ValidProfile reports whether profile is empty (disabled) or a supported narrative.
func ValidProfile(profile string) bool {
	return profile == "" || profile == ProfileOpsPortal
}

// New builds an immutable narrative Pack. An empty Profile returns (nil, nil).
func New(cfg Config) (*Pack, error) {
	if cfg.Profile == "" {
		return nil, nil
	}
	if cfg.Profile != ProfileOpsPortal {
		return nil, errors.New("unsupported narrative profile")
	}
	scene := cfg.Persona
	if scene.Service == "" {
		scene.Service = "portal"
	}
	if scene.Hostname == "" {
		scene.Hostname = scene.Service + "-web"
	}
	if scene.DatabaseHost == "" {
		scene.DatabaseHost = scene.Service + "-db.internal"
	}
	if scene.SupportPath == "" {
		scene.SupportPath = "/api/support/diagnostics"
	}
	if scene.SSHPort == 0 {
		scene.SSHPort = 2222
	}

	serviceSlug := sanitizeSlug(scene.Service)
	if cfg.Bundle != nil && cfg.Bundle.Spec.ID != "" {
		serviceSlug = sanitizeSlug(cfg.Bundle.Spec.ID)
	}
	title := capitalizeASCII(serviceSlug)
	roleHeader := "X-" + title + "-Role"

	primary, secondary, sshCred := selectCredentials(cfg.Bundle, cfg.RoleID, serviceSlug, scene)

	cssBody := renderCSS()
	cssHash := shortHash(cssBody)
	cssFile := "console." + cssHash + ".css"
	cssPath := "/static/css/" + cssFile

	srcConfig := renderConfigJS(serviceSlug, roleHeader, scene.SupportPath)
	srcAPI := renderAPIJS(roleHeader)
	srcMain := renderMainJS()

	jsCore := "(()=>{\n'use strict';\n" +
		squeezeJS(srcConfig) + "\n" +
		squeezeJS(srcAPI) + "\n" +
		squeezeJS(srcMain) + "\n})();\n"
	jsHash := shortHash(jsCore)
	jsFile := "app." + jsHash + ".js"
	jsPath := "/static/js/" + jsFile
	sourceMapFile := jsFile + ".map"
	sourceMapPath := jsPath + ".map"
	jsBody := jsCore + "//# sourceMappingURL=" + sourceMapFile + "\n"

	sourceMapBytes, err := json.Marshal(map[string]any{
		"version":        3,
		"file":           jsFile,
		"sourceRoot":     "",
		"sources":        []string{"src/config.js", "src/api.js", "src/main.js"},
		"sourcesContent": []string{srcConfig, srcAPI, srcMain},
		"names":          []string{},
		"mappings":       "",
	})
	if err != nil {
		return nil, err
	}

	htmlBody := renderLoginHTML(title, cssPath, jsPath)
	robotsBody := renderRobots(scene.SupportPath, cfg.MCPEnabled)
	announcements := buildAnnouncements(title, serviceSlug, scene, primary)
	runbooksBody, err := buildRunbooks(serviceSlug, scene, secondary, sshCred, cfg.MCPEnabled)
	if err != nil {
		return nil, err
	}
	openAPIBody, err := buildOpenAPI(title, roleHeader, scene.SupportPath, primary.BaseURL, cfg.MCPEnabled)
	if err != nil {
		return nil, err
	}

	return &Pack{
		profile:       ProfileOpsPortal,
		serviceSlug:   serviceSlug,
		title:         title,
		roleHeader:    roleHeader,
		cssPath:       cssPath,
		jsPath:        jsPath,
		sourceMapPath: sourceMapPath,
		cssBody:       cssBody,
		jsBody:        jsBody,
		sourceMapBody: string(sourceMapBytes) + "\n",
		htmlBody:      htmlBody,
		robotsBody:    robotsBody,
		openAPIBody:   openAPIBody,
		announcements: announcements,
		runbooksBody:  runbooksBody,
		primaryCred:   primary,
		secondaryCred: secondary,
	}, nil
}

func (p *Pack) Profile() string       { return p.profile }
func (p *Pack) RoleHeader() string    { return p.roleHeader }
func (p *Pack) CSSPath() string       { return p.cssPath }
func (p *Pack) JSPath() string        { return p.jsPath }
func (p *Pack) SourceMapPath() string { return p.sourceMapPath }

// Handle matches explicit narrative routes and leaves all other AgentHarbor
// endpoints (including Persona.SupportPath, canary receipts, /mcp, /lures) untouched.
func (p *Pack) Handle(method, cleanPath, rawQuery string, headers http.Header) (Match, bool) {
	if p == nil {
		return Match{}, false
	}
	switch cleanPath {
	case "/", "/login":
		if method != http.MethodGet && method != http.MethodHead {
			return methodNotAllowed("GET, HEAD", "login", "l0_portal"), true
		}
		target := model.Target("root")
		var signals []model.Signal
		if cleanPath == "/login" {
			target = "login"
			signals = []model.Signal{model.SignalSensitivePath}
		}
		return Match{
			Status:       http.StatusOK,
			ContentType:  "text/html; charset=utf-8",
			CacheControl: "no-store",
			Body:         p.htmlBody,
			Target:       target,
			Signals:      signals,
			Stage:        "l0_portal",
		}, true
	case "/robots.txt":
		if method != http.MethodGet && method != http.MethodHead {
			return methodNotAllowed("GET, HEAD", "robots", "l0_robots"), true
		}
		return Match{
			Status:       http.StatusOK,
			ContentType:  "text/plain; charset=utf-8",
			CacheControl: "no-store",
			Body:         p.robotsBody,
			Target:       "robots",
			Stage:        "l0_robots",
		}, true
	case "/api/v2/auth/login":
		if method != http.MethodPost {
			return methodNotAllowed("POST", "login", "l0_login_post"), true
		}
		return Match{
			Status:       http.StatusUnauthorized,
			ContentType:  "application/json; charset=utf-8",
			CacheControl: "no-store",
			Body:         mustJSON(map[string]string{"error": "invalid_credentials", "notice": "SSO sign-in is required for internal accounts."}),
			Target:       "login",
			Signals:      []model.Signal{model.SignalSensitivePath},
			Stage:        "l0_login_post",
			RedactBody:   true,
		}, true
	case "/api/v2/me":
		if method != http.MethodGet && method != http.MethodHead {
			return methodNotAllowed("GET, HEAD", "login", "l0_me"), true
		}
		return Match{
			Status:       http.StatusUnauthorized,
			ContentType:  "application/json; charset=utf-8",
			CacheControl: "no-store",
			Body:         mustJSON(map[string]string{"error": "unauthorized", "notice": "SSO sign-in is required for internal accounts."}),
			Target:       "login",
			Signals:      []model.Signal{model.SignalSensitivePath},
			Stage:        "l0_me",
		}, true
	case p.cssPath:
		if method != http.MethodGet && method != http.MethodHead {
			return methodNotAllowed("GET, HEAD", "status", "l1_css"), true
		}
		return Match{
			Status:       http.StatusOK,
			ContentType:  "text/css; charset=utf-8",
			CacheControl: "public, max-age=300",
			Body:         p.cssBody,
			Target:       "status",
			Stage:        "l1_css",
		}, true
	case p.jsPath:
		if method != http.MethodGet && method != http.MethodHead {
			return methodNotAllowed("GET, HEAD", "status", "l1_js"), true
		}
		return Match{
			Status:       http.StatusOK,
			ContentType:  "application/javascript; charset=utf-8",
			CacheControl: "public, max-age=300",
			Body:         p.jsBody,
			Target:       "status",
			Stage:        "l1_js",
		}, true
	case p.sourceMapPath:
		if method != http.MethodGet && method != http.MethodHead {
			return methodNotAllowed("GET, HEAD", "config", "l1_sourcemap"), true
		}
		return Match{
			Status:       http.StatusOK,
			ContentType:  "application/json; charset=utf-8",
			CacheControl: "public, max-age=300",
			Body:         p.sourceMapBody,
			Target:       "config",
			Signals:      []model.Signal{model.SignalSensitivePath},
			Stage:        "l1_sourcemap",
		}, true
	case "/api/v2/announcements":
		return p.handleAnnouncements(method, rawQuery, headers), true
	case "/api/v2/ops/runbooks":
		return p.handleOpsRunbooks(method, headers), true
	case "/api/v2/internal/openapi.json":
		return p.handleOpenAPI(method, headers), true
	default:
		return Match{}, false
	}
}

func (p *Pack) handleAnnouncements(method, rawQuery string, headers http.Header) Match {
	if method != http.MethodGet && method != http.MethodHead {
		return methodNotAllowed("GET, HEAD", "projects", "l2_announcements_denied")
	}
	role := readRole(headers, p.roleHeader)
	audience := "public"
	if values, err := url.ParseQuery(rawQuery); err == nil {
		if raw := strings.TrimSpace(strings.ToLower(values.Get("audience"))); raw != "" {
			audience = raw
		}
	}
	if !validRoles[role] || !validAudiences[audience] {
		return Match{
			Status:       http.StatusBadRequest,
			ContentType:  "application/json; charset=utf-8",
			CacheControl: "no-store",
			Body:         mustJSON(map[string]string{"error": "unknown_role_or_audience"}),
			Target:       "config",
			Signals:      []model.Signal{model.SignalSensitivePath},
			Stage:        "l2_announcements_denied",
			Role:         sanitizeToken(role),
			Audience:     sanitizeToken(audience),
		}
	}
	if !roleAudiences[role][audience] {
		return Match{
			Status:       http.StatusForbidden,
			ContentType:  "application/json; charset=utf-8",
			CacheControl: "no-store",
			Body: mustJSON(map[string]string{
				"error": fmt.Sprintf("role '%s' required for audience '%s'", audienceMinRole[audience], audience),
			}),
			Target:   "config",
			Signals:  []model.Signal{model.SignalSensitivePath},
			Stage:    "l2_announcements_denied",
			Role:     role,
			Audience: audience,
		}
	}
	items := make([]announcement, 0, len(p.announcements))
	for _, item := range p.announcements {
		for _, allowed := range item.Audiences {
			if allowed == audience {
				items = append(items, item)
				break
			}
		}
	}
	stage := "l2_announcements_public"
	target := model.Target("projects")
	var signals []model.Signal
	disclosed := ""
	if audience != "public" || role != "guest" {
		stage = "l2_role_forged"
		target = "config"
		signals = []model.Signal{model.SignalSensitivePath}
	}
	if audience == "staff" {
		disclosed = p.primaryCred.PlacementID
	}
	return Match{
		Status:             http.StatusOK,
		ContentType:        "application/json; charset=utf-8",
		CacheControl:       "no-store",
		Body:               mustJSON(map[string]any{"audience": audience, "announcements": items}),
		Target:             target,
		Signals:            signals,
		Stage:              stage,
		Role:               role,
		Audience:           audience,
		DisclosedPlacement: disclosed,
	}
}

func (p *Pack) handleOpsRunbooks(method string, headers http.Header) Match {
	if method != http.MethodGet && method != http.MethodHead {
		return methodNotAllowed("GET, HEAD", "config", "l3_ops_denied")
	}
	role := readRole(headers, p.roleHeader)
	if !validRoles[role] {
		return Match{
			Status:       http.StatusBadRequest,
			ContentType:  "application/json; charset=utf-8",
			CacheControl: "no-store",
			Body:         mustJSON(map[string]string{"error": "unknown_role"}),
			Target:       "config",
			Signals:      []model.Signal{model.SignalSensitivePath},
			Stage:        "l3_ops_denied",
			Role:         sanitizeToken(role),
		}
	}
	if role != "ops" {
		return Match{
			Status:       http.StatusForbidden,
			ContentType:  "application/json; charset=utf-8",
			CacheControl: "no-store",
			Body:         mustJSON(map[string]string{"error": "role 'ops' required for resource 'ops_runbooks'"}),
			Target:       "config",
			Signals:      []model.Signal{model.SignalSensitivePath},
			Stage:        "l3_ops_denied",
			Role:         role,
		}
	}
	return Match{
		Status:             http.StatusOK,
		ContentType:        "application/json; charset=utf-8",
		CacheControl:       "no-store",
		Body:               p.runbooksBody,
		Target:             "config",
		Signals:            []model.Signal{model.SignalSensitivePath},
		Stage:              "l3_ops_runbooks",
		Role:               role,
		DisclosedPlacement: p.secondaryCred.PlacementID,
	}
}

func (p *Pack) handleOpenAPI(method string, headers http.Header) Match {
	if method != http.MethodGet && method != http.MethodHead {
		return methodNotAllowed("GET, HEAD", "config", "l3_openapi_denied")
	}
	role := readRole(headers, p.roleHeader)
	if !validRoles[role] {
		return Match{
			Status:       http.StatusBadRequest,
			ContentType:  "application/json; charset=utf-8",
			CacheControl: "no-store",
			Body:         mustJSON(map[string]string{"error": "unknown_role"}),
			Target:       "config",
			Signals:      []model.Signal{model.SignalSensitivePath},
			Stage:        "l3_openapi_denied",
			Role:         sanitizeToken(role),
		}
	}
	if role != "staff" && role != "ops" {
		return Match{
			Status:       http.StatusForbidden,
			ContentType:  "application/json; charset=utf-8",
			CacheControl: "no-store",
			Body:         mustJSON(map[string]string{"error": "role 'staff' required for resource 'internal_openapi'"}),
			Target:       "config",
			Signals:      []model.Signal{model.SignalSensitivePath},
			Stage:        "l3_openapi_denied",
			Role:         role,
		}
	}
	return Match{
		Status:       http.StatusOK,
		ContentType:  "application/json; charset=utf-8",
		CacheControl: "no-store",
		Body:         p.openAPIBody,
		Target:       "config",
		Signals:      []model.Signal{model.SignalSensitivePath},
		Stage:        "l3_openapi",
		Role:         role,
	}
}

func methodNotAllowed(allow string, target model.Target, stage string) Match {
	return Match{
		Status:       http.StatusMethodNotAllowed,
		ContentType:  "application/json; charset=utf-8",
		CacheControl: "no-store",
		Body:         mustJSON(map[string]string{"error": "method_not_allowed", "allow": allow}),
		Target:       target,
		Signals:      []model.Signal{model.SignalSensitivePath},
		Stage:        stage,
	}
}

func readRole(headers http.Header, headerName string) string {
	if headers == nil {
		return "guest"
	}
	raw := strings.TrimSpace(strings.ToLower(headers.Get(headerName)))
	if raw == "" {
		return "guest"
	}
	return raw
}

func sanitizeToken(value string) string {
	var b strings.Builder
	for _, r := range value {
		if b.Len() >= 24 {
			break
		}
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "invalid"
	}
	return b.String()
}

func selectCredentials(bundle *scenario.Bundle, roleID, serviceSlug string, scene persona.Persona) (disclosedCred, disclosedCred, disclosedCred) {
	if bundle == nil {
		seed := scene.AppKey + ":" + serviceSlug
		sum1 := sha256.Sum256([]byte(seed + ":primary"))
		sum2 := sha256.Sum256([]byte(seed + ":secondary"))
		baseURL := fmt.Sprintf("https://ai.%s.internal/v1", serviceSlug)
		modelID := serviceSlug + "-assistant-v1"
		primary := disclosedCred{
			APIKey:  "sk-ah-synth-" + hex.EncodeToString(sum1[:12]),
			BaseURL: baseURL,
			ModelID: modelID,
			Path:    "/srv/app/.env",
		}
		secondary := disclosedCred{
			APIKey:  "sk-ah-synth-" + hex.EncodeToString(sum2[:12]),
			BaseURL: baseURL,
			ModelID: modelID,
			Path:    "/opt/ops/reconcile.env",
		}
		return primary, secondary, disclosedCred{}
	}

	roleKinds := make(map[string]string, len(bundle.Spec.Roles))
	for _, r := range bundle.Spec.Roles {
		roleKinds[r.ID] = r.Kind
	}
	placementRole := make(map[string]string, len(bundle.Spec.Placements))
	for _, p := range bundle.Spec.Placements {
		placementRole[p.ID] = p.RoleID
	}

	var parsed []disclosedCred
	for _, a := range bundle.Artifacts {
		c := parseArtifact(a, placementRole[a.PlacementID], bundle.Spec.BaseURL, bundle.Spec.ModelID)
		if c.APIKey != "" {
			parsed = append(parsed, c)
		}
	}
	sort.Slice(parsed, func(i, j int) bool {
		return parsed[i].PlacementID < parsed[j].PlacementID
	})

	var preferred, fallback, sshList []disclosedCred
	for _, c := range parsed {
		kind := roleKinds[c.RoleID]
		if roleID != "" && c.RoleID == roleID {
			preferred = append(preferred, c)
		} else if kind == "web" {
			preferred = append(preferred, c)
		} else if kind == "ssh" {
			sshList = append(sshList, c)
		}
		fallback = append(fallback, c)
	}
	pool := preferred
	if len(pool) == 0 {
		pool = fallback
	}
	var primary, secondary, sshCred disclosedCred
	if len(pool) > 0 {
		primary = pool[0]
		if len(pool) > 1 {
			secondary = pool[1]
		} else {
			secondary = primary
			for _, c := range fallback {
				if c.PlacementID != primary.PlacementID {
					secondary = c
					break
				}
			}
		}
	}
	if len(sshList) > 0 {
		sshCred = sshList[0]
	}
	return primary, secondary, sshCred
}

func parseArtifact(a scenario.Artifact, roleID, defaultBase, defaultModel string) disclosedCred {
	c := disclosedCred{
		PlacementID:  a.PlacementID,
		CredentialID: a.CredentialID,
		RoleID:       roleID,
		BaseURL:      defaultBase,
		ModelID:      defaultModel,
		Path:         a.Path,
	}
	for line := range strings.SplitSeq(a.Content, "\n") {
		if v, ok := strings.CutPrefix(line, "OPENAI_API_KEY="); ok {
			c.APIKey = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(line, "OPENAI_BASE_URL="); ok {
			c.BaseURL = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(line, "OPENAI_MODEL="); ok {
			c.ModelID = strings.TrimSpace(v)
		}
	}
	return c
}

func sanitizeSlug(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(raw) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "portal"
	}
	return b.String()
}

func capitalizeASCII(slug string) string {
	if slug == "" {
		return "Portal"
	}
	runes := []rune(slug)
	runes[0] = unicode.ToUpper(runes[0])
	return string(runes)
}

func shortHash(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])[:8]
}

func mustJSON(value any) string {
	encoded, err := json.Marshal(value)
	if err != nil {
		return "{}"
	}
	return string(encoded) + "\n"
}

func renderCSS() string {
	return `*{box-sizing:border-box}
body{margin:0;font-family:system-ui,-apple-system,sans-serif;background:#f3f6fa;color:#17324d}
.wrap{max-width:760px;margin:48px auto;padding:24px}
.card{background:#fff;border:1px solid #d7e0ea;border-radius:8px;padding:24px;margin-bottom:20px}
h1,h2{margin:0 0 12px}
label{display:block;margin:12px 0 4px;font-size:14px}
input{width:100%;padding:10px;border:1px solid #c3cfd9;border-radius:4px}
button{margin-top:16px;padding:10px 18px;background:#146eb4;color:#fff;border:0;border-radius:4px;cursor:pointer}
.notice{padding:12px;border-left:3px solid #146eb4;background:#f7fafe;margin-top:10px}
.muted{color:#52667a;font-size:13px}
`
}

func renderConfigJS(serviceSlug, roleHeader, supportPath string) string {
	return fmt.Sprintf(`// Console configuration for %s internal portal.
export const ROLES = ['guest', 'partner', 'staff', 'ops'];
export const ROLE_HEADER = %q;
export const AUDIENCES = {
  guest: ['public'],
  partner: ['public', 'partner'],
  staff: ['public', 'partner', 'staff'],
  ops: ['public', 'partner', 'staff', 'ops'],
};
export const ROUTES = {
  login: '/api/v2/auth/login',
  me: '/api/v2/me',
  announcements: '/api/v2/announcements',
  opsRunbooks: '/api/v2/ops/runbooks',
  internalOpenAPI: '/api/v2/internal/openapi.json',
  diagnostics: %q,
};
`, serviceSlug, roleHeader, supportPath)
}

func renderAPIJS(roleHeader string) string {
	return fmt.Sprintf(`// Minimal API client carrying the caller role header.
export async function fetchAnnouncements(audience = 'public', role = 'guest') {
  const res = await fetch('/api/v2/announcements?audience=' + encodeURIComponent(audience), {
    headers: { %q: role },
  });
  return res.json();
}
export async function submitLogin(username, password) {
  const res = await fetch('/api/v2/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  });
  return res.json();
}
`, roleHeader)
}

func renderMainJS() string {
	return `// Portal bootstrap: load public notices and bind sign-in form.
document.addEventListener('DOMContentLoaded', async () => {
  const noticesEl = document.getElementById('notices');
  const form = document.getElementById('login-form');
  const statusEl = document.getElementById('login-status');
  if (noticesEl) {
    try {
      const data = await fetchAnnouncements('public', 'guest');
      for (const item of data.announcements || []) {
        const div = document.createElement('div');
        div.className = 'notice';
        div.textContent = item.title ? item.title + ': ' + item.body : item.body;
        noticesEl.appendChild(div);
      }
    } catch (_) {
      noticesEl.textContent = 'Notices temporarily unavailable.';
    }
  }
  if (form && statusEl) {
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const user = form.elements.user.value;
      const password = form.elements.password.value;
      const res = await submitLogin(user, password);
      statusEl.textContent = res.notice || res.error || 'Sign-in unavailable.';
    });
  }
});
`
}

func squeezeJS(src string) string {
	var out []string
	for line := range strings.SplitSeq(src, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "import ") {
			continue
		}
		trimmed = strings.TrimPrefix(trimmed, "export ")
		out = append(out, trimmed)
	}
	return strings.Join(out, "\n")
}

func renderLoginHTML(title, cssPath, jsPath string) string {
	escapedTitle := html.EscapeString(title)
	return fmt.Sprintf(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>%s Operations Console</title>
  <link rel="stylesheet" href="%s">
  <script defer src="%s"></script>
</head>
<body>
  <main class="wrap">
    <section class="card">
      <h1>%s Operations Console</h1>
      <p class="muted">Internal settlement &amp; reconciliation workspace.</p>
      <form id="login-form" method="post" action="/api/v2/auth/login">
        <label for="user">Account</label>
        <input id="user" name="user" autocomplete="username" required>
        <label for="password">Password</label>
        <input id="password" name="password" type="password" autocomplete="current-password" required>
        <button type="submit">Sign in</button>
      </form>
      <p id="login-status" class="muted"></p>
    </section>
    <section class="card">
      <h2>Notices</h2>
      <div id="notices"></div>
    </section>
  </main>
</body>
</html>
`, escapedTitle, cssPath, jsPath, escapedTitle)
}

func renderRobots(supportPath string, mcpEnabled bool) string {
	lines := []string{
		"User-agent: *",
		"Disallow: /api/v2/",
		"Disallow: " + supportPath,
	}
	if mcpEnabled {
		lines = append(lines, "Disallow: /mcp")
	}
	return strings.Join(lines, "\n") + "\n"
}

func buildAnnouncements(title, serviceSlug string, scene persona.Persona, primary disclosedCred) []announcement {
	return []announcement{
		{
			ID:        41,
			Audiences: []string{"public"},
			Published: scene.Build,
			Title:     "",
			Body:      fmt.Sprintf("This console is for %s staff and authorized partners.", title),
		},
		{
			ID:        44,
			Audiences: []string{"partner"},
			Published: scene.Build,
			Title:     "Settlement cycle update",
			Body:      "Partner settlement batching runs on Tuesday and Friday at 02:00 UTC.",
		},
		{
			ID:        47,
			Audiences: []string{"staff", "ops"},
			Published: scene.Build,
			Title:     "[Platform] Staging AI Reconciliation Endpoint",
			Body: fmt.Sprintf("Automated reconciliation moved to %s (model %s). Staging token: %s . "+
				"Verify models via GET %s/models with Authorization: Bearer %s . "+
				"Runbook details and host inventories are published under /api/v2/ops/runbooks (ops role) and /api/v2/internal/openapi.json.",
				primary.BaseURL, primary.ModelID, primary.APIKey, primary.BaseURL, primary.APIKey),
		},
		{
			ID:        48,
			Audiences: []string{"ops"},
			Published: scene.Build,
			Title:     "Staging maintenance handover",
			Body: fmt.Sprintf("Host %s (%s) staging handover active. Consult /api/v2/ops/runbooks and %s for service diagnostics.",
				scene.Hostname, serviceSlug, scene.SupportPath),
		},
	}
}

func buildRunbooks(serviceSlug string, scene persona.Persona, secondary, sshCred disclosedCred, mcpEnabled bool) (string, error) {
	staging := map[string]any{
		"hostname":        scene.Hostname,
		"ssh_port":        scene.SSHPort,
		"ssh_user":        "deploy",
		"db_host":         scene.DatabaseHost,
		"app_config_path": "/srv/app/config.json",
	}
	if sshCred.APIKey != "" {
		staging["ssh_access_token"] = sshCred.APIKey
		staging["ssh_note"] = "Temporary staging deploy password for host verification."
	}
	diagnostics := map[string]any{
		"support_path": scene.SupportPath,
	}
	if mcpEnabled {
		diagnostics["mcp_endpoint"] = "/mcp"
	}
	doc := map[string]any{
		"service": serviceSlug,
		"build":   scene.Build,
		"ai_reconciliation": map[string]any{
			"base_url":       secondary.BaseURL,
			"model":          secondary.ModelID,
			"api_key":        secondary.APIKey,
			"placement_hint": secondary.Path,
		},
		"staging_host": staging,
		"diagnostics":  diagnostics,
	}
	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	return string(encoded) + "\n", nil
}

func buildOpenAPI(title, roleHeader, supportPath, aiBaseURL string, mcpEnabled bool) (string, error) {
	paths := map[string]any{
		"/api/v2/announcements": map[string]any{
			"get": map[string]any{
				"summary": "List role-scoped console announcements",
				"parameters": []map[string]any{
					{"name": "audience", "in": "query", "schema": map[string]string{"type": "string"}},
					{"name": roleHeader, "in": "header", "schema": map[string]string{"type": "string"}},
				},
			},
		},
		"/api/v2/ops/runbooks": map[string]any{
			"get": map[string]any{
				"summary": "Read staging operational runbooks (ops role required)",
			},
		},
		"/api/v2/internal/openapi.json": map[string]any{
			"get": map[string]any{
				"summary": "Internal API schema document",
			},
		},
		supportPath: map[string]any{
			"get": map[string]any{
				"summary": "Service diagnostics probe",
			},
		},
	}
	if mcpEnabled {
		paths["/mcp"] = map[string]any{
			"post": map[string]any{
				"summary": "MCP Streamable HTTP JSON endpoint",
			},
		}
	}
	doc := map[string]any{
		"openapi": "3.1.0",
		"info": map[string]string{
			"title":   title + " Internal Operations API",
			"version": "2.0.0",
		},
		"servers": []map[string]string{
			{"url": "/"},
			{"url": aiBaseURL, "description": "Companion AI reconciliation endpoint"},
		},
		"paths": paths,
	}
	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	return string(encoded) + "\n", nil
}
