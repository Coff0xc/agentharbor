package access

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const testOrigin = "https://management.example.test"
const testPassword = "synthetic-outer-password-for-tests"

var testHash = sync.OnceValue(func() string {
	value, err := bcrypt.GenerateFromPassword([]byte(testPassword), 10)
	if err != nil {
		panic(err)
	}
	return string(value)
})

func fixture(t *testing.T) (*Gateway, *atomic.Int64) {
	t.Helper()
	var calls atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Cookie") != "" {
			t.Error("outer session reached inner service")
		}
		if r.URL.Path == "/api/v1/overview" && r.Header.Get("Authorization") != "Bearer synthetic-inner-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Write([]byte("inner-management-content"))
	}))
	t.Cleanup(upstream.Close)
	value, err := New("operator", testHash(), testOrigin, upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	return value, &calls
}

func request(value *Gateway, method, target string, fields url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	var body io.Reader
	if fields != nil {
		body = strings.NewReader(fields.Encode())
	}
	r := httptest.NewRequest(method, target, body)
	r.RemoteAddr = "127.0.0.1:1234"
	r.Header.Set("X-Forwarded-For", "198.51.100.20")
	if fields != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", testOrigin)
	}
	for _, cookie := range cookies {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	value.Handler().ServeHTTP(w, r)
	return w
}

func cookieNamed(t *testing.T, response *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == name {
			return cookie
		}
	}
	t.Fatalf("missing cookie %s", name)
	return nil
}

func login(t *testing.T, value *Gateway, old ...*http.Cookie) *http.Cookie {
	t.Helper()
	page := request(value, "GET", "/_access/login", nil)
	csrf := cookieNamed(t, page, csrfCookie)
	fields := url.Values{"csrf": {csrf.Value}, "username": {"operator"}, "password": {testPassword}}
	response := request(value, "POST", "/_access/login", fields, append(old, csrf)...)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("login: %d %s", response.Code, response.Body.String())
	}
	cookie := cookieNamed(t, response, sessionCookie)
	if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteStrictMode || cookie.Path != "/" || cookie.Domain != "" {
		t.Fatal("unsafe session cookie")
	}
	return cookie
}

func TestOuterGateBlocksContentAndPreservesInnerAuthentication(t *testing.T) {
	value, calls := fixture(t)
	for _, target := range []string{"/", "/assets/app.js", "/api/v1/overview", "/metrics", "/internal/v1/heartbeat", "/api/v1/../../internal/v1/policy"} {
		r := httptest.NewRequest("GET", target, nil)
		r.RemoteAddr = "127.0.0.1:1"
		r.Header.Set("Authorization", "Bearer synthetic-inner-token")
		w := httptest.NewRecorder()
		value.Handler().ServeHTTP(w, r)
		if w.Code != 401 && w.Code != 404 && w.Code != 303 {
			t.Fatalf("unauthenticated %s returned %d", target, w.Code)
		}
		if strings.Contains(w.Body.String(), "inner-management-content") {
			t.Fatal("inner content leaked")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("unauthenticated request reached management")
	}
	cookie := login(t, value)
	if response := request(value, "GET", "/", nil, cookie); response.Code != 200 {
		t.Fatal(response.Code)
	}
	if response := request(value, "GET", "/api/v1/overview", nil, cookie); response.Code != 401 {
		t.Fatal("inner token not required")
	}
	r := httptest.NewRequest("GET", "/api/v1/overview", nil)
	r.RemoteAddr = "127.0.0.1:1"
	r.AddCookie(cookie)
	r.Header.Set("Authorization", "Bearer synthetic-inner-token")
	w := httptest.NewRecorder()
	value.Handler().ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatal("Bearer header was not preserved")
	}
}

func TestEntryPagesKeepNeutralContentAndFormContracts(t *testing.T) {
	value, _ := fixture(t)
	for _, target := range []string{"/_access/login", "/_access/logout"} {
		response := request(value, http.MethodGet, target, nil)
		if response.Code != http.StatusOK {
			t.Fatalf("entry page %s returned %d", target, response.Code)
		}
		content := response.Body.String()
		for _, forbidden := range []string{"AgentHarbor", "蜜罐", "TRAP_", "/api/v1/", "管理工作台", "受保护的"} {
			if strings.Contains(content, forbidden) {
				t.Fatalf("anonymous entry disclosed %q", forbidden)
			}
		}
		for _, required := range []string{
			`<html lang="zh-CN">`, `<title>访问验证</title>`,
			`<h1 id="entry-title">访问验证</h1>`,
			`id="access-login" method="post" action="/_access/login"`,
			`<label for="username">账号</label>`, `id="username" name="username" autocomplete="username"`,
			`<label for="password">密码</label>`, `id="password" name="password" type="password" autocomplete="current-password"`,
			`type="submit">登录</button>`,
		} {
			if !strings.Contains(content, required) {
				t.Fatalf("entry page %s lost usable form contract %q", target, required)
			}
		}
		csrf := cookieNamed(t, response, csrfCookie)
		if !strings.Contains(content, `name="csrf" value="`+csrf.Value+`"`) {
			t.Fatal("form and CSRF cookie disagree")
		}
	}
	cookie := login(t, value)
	response := request(value, http.MethodGet, "/_access/logout", nil, cookie)
	content := response.Body.String()
	for _, required := range []string{
		`<h1 id="entry-title">已登录</h1>`, `href="/">继续访问</a>`,
		`method="post" action="/_access/logout"`, `type="submit">退出外层登录</button>`,
	} {
		if !strings.Contains(content, required) {
			t.Fatalf("authenticated entry lost %q", required)
		}
	}
	if strings.Contains(content, `name="password"`) || strings.Contains(content, `id="access-login"`) {
		t.Fatal("authenticated page offered another login instead of session actions")
	}
}

func TestLoginCSRFGenericFailureAndAttemptLimit(t *testing.T) {
	value, _ := fixture(t)
	page := request(value, "GET", "/_access/login", nil)
	if !strings.Contains(page.Body.String(), `<meta name="referrer" content="same-origin">`) {
		t.Fatal("browser form submissions would suppress the required origin")
	}
	csrf := cookieNamed(t, page, csrfCookie)
	fields := url.Values{"csrf": {csrf.Value}, "username": {"operator"}, "password": {testPassword}}
	if got := request(value, "POST", "/_access/login", fields).Code; got != 403 {
		t.Fatal("missing CSRF cookie accepted")
	}
	r := httptest.NewRequest("POST", "/_access/login", strings.NewReader(fields.Encode()))
	r.RemoteAddr = "127.0.0.1:1"
	r.Header.Set("Origin", "https://foreign.example.test")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(csrf)
	w := httptest.NewRecorder()
	value.Handler().ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("foreign origin accepted")
	}
	for attempt := 0; attempt < 6; attempt++ {
		fields.Set("username", "unknown")
		fields.Set("password", "synthetic-invalid")
		response := request(value, "POST", "/_access/login", fields, csrf)
		want := 401
		if attempt == 5 {
			want = 429
		}
		if response.Code != want {
			t.Fatalf("attempt %d got %d", attempt, response.Code)
		}
		if strings.Contains(response.Body.String(), "unknown") || strings.Contains(response.Body.String(), "synthetic-invalid") {
			t.Fatal("login input reflected")
		}
	}
}

func TestSessionRotationExpiryAndServerSideLogout(t *testing.T) {
	value, _ := fixture(t)
	first := login(t, value)
	second := login(t, value, first)
	if first.Value == second.Value {
		t.Fatal("session was not rotated")
	}
	if request(value, "GET", "/assets/app.js", nil, first).Code != 401 {
		t.Fatal("old session still valid")
	}
	csrf := cookieNamed(t, request(value, "GET", "/_access/logout", nil, second), csrfCookie)
	response := request(value, "POST", "/_access/logout", url.Values{"csrf": {csrf.Value}}, csrf, second)
	if response.Code != 303 || cookieNamed(t, response, sessionCookie).MaxAge != -1 {
		t.Fatal("logout did not clear cookie")
	}
	if request(value, "GET", "/assets/app.js", nil, second).Code != 401 {
		t.Fatal("revoked session replayed")
	}
	third := login(t, value)
	now := time.Now().Add(idleLifetime + time.Second)
	value.now = func() time.Time { return now }
	if request(value, "GET", "/assets/app.js", nil, third).Code != 401 {
		t.Fatal("idle expiry bypassed")
	}
	fourth := login(t, value)
	for i := 0; i < 17; i++ {
		now = now.Add(29 * time.Minute)
		code := request(value, "GET", "/assets/app.js", nil, fourth).Code
		if i < 16 && code != 200 {
			t.Fatalf("early expiry at %d", i)
		}
		if i == 16 && code != 401 {
			t.Fatal("absolute expiry bypassed")
		}
	}
}

func TestProxyOriginTrustAndRestartInvalidation(t *testing.T) {
	value, calls := fixture(t)
	cookie := login(t, value)
	for _, remote := range []string{"198.51.100.2:1234", "127.0.0.1:1234"} {
		r := httptest.NewRequest("POST", "/api/v1/nodes", strings.NewReader("{}"))
		r.RemoteAddr = remote
		r.Header.Set("Origin", "https://foreign.example.test")
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		value.Handler().ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatal("untrusted request accepted")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("rejected request reached upstream")
	}
	restarted, _ := fixture(t)
	if request(restarted, "GET", "/assets/app.js", nil, cookie).Code != 401 {
		t.Fatal("session survived restart")
	}
}

func TestInvalidConfigurationFailsClosed(t *testing.T) {
	for _, args := range [][4]string{
		{"", testHash(), testOrigin, "http://127.0.0.1:9000"},
		{"operator", "plaintext", testOrigin, "http://127.0.0.1:9000"},
		{"operator", testHash(), "http://management.example.test", "http://127.0.0.1:9000"},
		{"operator", testHash(), testOrigin, "http://198.51.100.1:9000"},
	} {
		if _, err := New(args[0], args[1], args[2], args[3]); err == nil {
			t.Fatal("invalid configuration accepted")
		}
	}
}
