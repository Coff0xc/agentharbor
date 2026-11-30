// Package access provides a separate browser session boundary for public management.
package access

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"errors"
	"html/template"
	"log"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/Coff0xc/agentharbor/internal/api"
	"github.com/Coff0xc/agentharbor/internal/delivery"

	"golang.org/x/crypto/bcrypt"
)

const (
	sessionCookie = "__Host-ah_access"
	csrfCookie    = "__Host-ah_csrf"
	idleLifetime  = 30 * time.Minute
	maxLifetime   = 8 * time.Hour
	maxSessions   = 128
)

//go:embed web/*
var web embed.FS

var page = template.Must(template.ParseFS(web, "web/login.html"))

type session struct {
	created time.Time
	seen    time.Time
}

type Gateway struct {
	username string
	hash     []byte
	origin   string
	proxy    *httputil.ReverseProxy
	limiter  *delivery.RateLimiter
	global   *delivery.RateLimiter
	loginMu  sync.Mutex
	mu       sync.Mutex
	sessions map[[32]byte]session
	now      func() time.Time
}

// New accepts only HTTPS origins and a loopback upstream. It receives no inner administrator token.
func New(username, passwordHash, origin, upstream string) (*Gateway, error) {
	if username == "" || len(username) > 64 || strings.ContainsAny(username, "\r\n\t ") {
		return nil, errors.New("access username must contain 1-64 non-whitespace characters")
	}
	cost, err := bcrypt.Cost([]byte(passwordHash))
	if err != nil || cost < 10 || cost > 14 {
		return nil, errors.New("access password requires a bcrypt hash with cost 10-14")
	}
	public, err := url.Parse(origin)
	if err != nil || public.Scheme != "https" || public.Host == "" || public.User != nil || public.Path != "" || public.RawQuery != "" || public.Fragment != "" {
		return nil, errors.New("access origin must be an HTTPS origin without a path or credentials")
	}
	target, err := url.Parse(upstream)
	if err != nil || target.Scheme != "http" || target.User != nil || target.Path != "" || target.RawQuery != "" || target.Fragment != "" || !net.ParseIP(target.Hostname()).IsLoopback() {
		return nil, errors.New("access upstream must be an HTTP loopback address")
	}
	value := &Gateway{
		username: username, hash: []byte(passwordHash), origin: origin,
		limiter: delivery.NewRateLimiter(5), global: delivery.NewRateLimiter(30),
		sessions: make(map[[32]byte]session), now: time.Now,
	}
	value.proxy = &httputil.ReverseProxy{
		Rewrite: func(request *httputil.ProxyRequest) {
			request.SetURL(target)
			// The inner application uses Bearer authentication; outer cookies never reach it.
			request.Out.Header.Del("Cookie")
		},
		Transport: &http.Transport{
			DialContext:  (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
			MaxIdleConns: 32, MaxIdleConnsPerHost: 16, MaxConnsPerHost: 64,
			IdleConnTimeout: 30 * time.Second, ResponseHeaderTimeout: 20 * time.Second,
		},
		ErrorHandler: func(writer http.ResponseWriter, request *http.Request, _ error) {
			slog.Error("access_upstream_unavailable", "component", "access")
			api.Error(writer, http.StatusBadGateway, "management_unavailable")
		},
		ErrorLog: log.New(safeProxyLog{}, "", 0),
	}
	return value, nil
}

type safeProxyLog struct{}

func (safeProxyLog) Write(data []byte) (int, error) {
	slog.Warn("access_proxy_stream_error", "component", "access")
	return len(data), nil
}

func (value *Gateway) Handler() http.Handler {
	return api.SecureHeaders(api.NewGate(64).Wrap(http.HandlerFunc(value.serve)))
}

func (value *Gateway) serve(writer http.ResponseWriter, request *http.Request) {
	if !net.ParseIP(api.Peer(request)).IsLoopback() {
		api.Error(writer, http.StatusForbidden, "untrusted_proxy")
		return
	}
	if request.URL.Path == "/_access/healthz" && request.Method == http.MethodGet {
		api.Text(writer, http.StatusOK, "ok\n")
		return
	}
	if request.URL.Path == "/_access/style.css" && request.Method == http.MethodGet {
		http.ServeFileFS(writer, request, web, "web/style.css")
		return
	}
	if request.URL.Path == "/_access/login" {
		switch request.Method {
		case http.MethodGet:
			value.render(writer, request, http.StatusOK, "")
		case http.MethodPost:
			value.login(writer, request)
		default:
			api.Error(writer, http.StatusMethodNotAllowed, "method_not_allowed")
		}
		return
	}
	if request.URL.Path == "/_access/logout" {
		if request.Method == http.MethodGet {
			value.render(writer, request, http.StatusOK, "")
		} else if request.Method == http.MethodPost {
			if !value.validForm(writer, request) {
				return
			}
			value.revoke(request)
			setCookie(writer, sessionCookie, "", -1)
			setCookie(writer, csrfCookie, "", -1)
			writer.Header().Set("Clear-Site-Data", `"cache", "cookies", "storage"`)
			slog.Info("access_logout", "component", "access")
			http.Redirect(writer, request, "/_access/login", http.StatusSeeOther)
		} else {
			api.Error(writer, http.StatusMethodNotAllowed, "method_not_allowed")
		}
		return
	}
	if !managementPath(request.URL.Path) {
		api.NoRoute(writer, request)
		return
	}
	if !value.authenticated(request) {
		if request.URL.Path == "/" && api.Method(request, http.MethodGet, http.MethodHead) {
			http.Redirect(writer, request, "/_access/login", http.StatusSeeOther)
		} else {
			api.Error(writer, http.StatusUnauthorized, "access_login_required")
		}
		return
	}
	if request.Header.Get("Sec-Fetch-Site") == "cross-site" ||
		(!api.Method(request, http.MethodGet, http.MethodHead, http.MethodOptions) && request.Header.Get("Origin") != value.origin) {
		api.Error(writer, http.StatusForbidden, "origin_rejected")
		return
	}
	value.proxy.ServeHTTP(writer, request)
}

func managementPath(value string) bool {
	if path.Clean(value) != value && strings.TrimSuffix(value, "/") != path.Clean(value) {
		return false
	}
	return value == "/" || value == "/metrics" || strings.HasPrefix(value, "/assets/") || strings.HasPrefix(value, "/api/v1/")
}

func (value *Gateway) validForm(writer http.ResponseWriter, request *http.Request) bool {
	if request.Header.Get("Origin") != value.origin || request.Header.Get("Sec-Fetch-Site") == "cross-site" {
		api.Error(writer, http.StatusForbidden, "origin_rejected")
		return false
	}
	mediaType, _, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-www-form-urlencoded" {
		api.Error(writer, http.StatusUnsupportedMediaType, "unsupported_media_type")
		return false
	}
	request.Body = http.MaxBytesReader(writer, request.Body, 4096)
	if err := request.ParseForm(); err != nil {
		api.Error(writer, http.StatusBadRequest, "invalid_form")
		return false
	}
	csrf, err := request.Cookie(csrfCookie)
	if err != nil || len(csrf.Value) != 43 || !api.TokenEqual(request.PostForm.Get("csrf"), csrf.Value) {
		api.Error(writer, http.StatusForbidden, "csrf_rejected")
		return false
	}
	return true
}

func (value *Gateway) login(writer http.ResponseWriter, request *http.Request) {
	if !value.validForm(writer, request) {
		return
	}
	peer := net.ParseIP(request.Header.Get("X-Forwarded-For"))
	if peer == nil || !value.limiter.Allow(peer.String()) || !value.global.Allow("login") {
		writer.Header().Set("Retry-After", "60")
		value.render(writer, request, http.StatusTooManyRequests, "尝试次数过多，请一分钟后重试。")
		return
	}
	// Bound bcrypt CPU consumption independently of the HTTP connection limit.
	if !value.loginMu.TryLock() {
		writer.Header().Set("Retry-After", "2")
		value.render(writer, request, http.StatusTooManyRequests, "登录验证繁忙，请稍后重试。")
		return
	}
	password := request.PostForm.Get("password")
	err := bcrypt.CompareHashAndPassword(value.hash, []byte(password))
	value.loginMu.Unlock()
	if err != nil || !api.TokenEqual(request.PostForm.Get("username"), value.username) {
		slog.Warn("access_login_failed", "component", "access")
		value.render(writer, request, http.StatusUnauthorized, "账号或密码不正确。")
		return
	}
	token, err := randomToken()
	if err != nil {
		api.Error(writer, http.StatusInternalServerError, "entropy_unavailable")
		return
	}
	now := value.now()
	value.mu.Lock()
	for key, entry := range value.sessions {
		if now.Sub(entry.seen) >= idleLifetime || now.Sub(entry.created) >= maxLifetime {
			delete(value.sessions, key)
		}
	}
	if len(value.sessions) >= maxSessions {
		value.mu.Unlock()
		value.render(writer, request, http.StatusServiceUnavailable, "登录会话已满，请退出其他会话后重试。")
		return
	}
	if old, err := request.Cookie(sessionCookie); err == nil {
		delete(value.sessions, sha256.Sum256([]byte(old.Value)))
	}
	value.sessions[sha256.Sum256([]byte(token))] = session{created: now, seen: now}
	value.mu.Unlock()
	setCookie(writer, sessionCookie, token, int(maxLifetime.Seconds()))
	setCookie(writer, csrfCookie, "", -1)
	slog.Info("access_login_succeeded", "component", "access")
	http.Redirect(writer, request, "/", http.StatusSeeOther)
}

func (value *Gateway) authenticated(request *http.Request) bool {
	cookie, err := request.Cookie(sessionCookie)
	if err != nil || len(cookie.Value) != 43 {
		return false
	}
	key := sha256.Sum256([]byte(cookie.Value))
	value.mu.Lock()
	defer value.mu.Unlock()
	entry, ok := value.sessions[key]
	now := value.now()
	if !ok || now.Sub(entry.seen) >= idleLifetime || now.Sub(entry.created) >= maxLifetime {
		delete(value.sessions, key)
		return false
	}
	entry.seen = now
	value.sessions[key] = entry
	return true
}

func (value *Gateway) revoke(request *http.Request) {
	if cookie, err := request.Cookie(sessionCookie); err == nil {
		value.mu.Lock()
		delete(value.sessions, sha256.Sum256([]byte(cookie.Value)))
		value.mu.Unlock()
	}
}

func (value *Gateway) render(writer http.ResponseWriter, request *http.Request, status int, message string) {
	csrf, err := randomToken()
	if err != nil {
		api.Error(writer, http.StatusInternalServerError, "entropy_unavailable")
		return
	}
	setCookie(writer, csrfCookie, csrf, 600)
	var output bytes.Buffer
	if err := page.Execute(&output, struct {
		CSRF, Error   string
		Authenticated bool
	}{csrf, message, value.authenticated(request)}); err != nil {
		slog.Error("access_template_failed", "component", "access")
		api.Error(writer, http.StatusInternalServerError, "page_unavailable")
		return
	}
	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	writer.WriteHeader(status)
	if _, err := writer.Write(output.Bytes()); err != nil {
		slog.Warn("access_response_write_failed", "component", "access")
	}
}

func randomToken() (string, error) {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func setCookie(writer http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(writer, &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: maxAge,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
}
