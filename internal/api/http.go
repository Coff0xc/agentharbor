package api

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"unicode/utf8"
)

const (
	MaxDocumentBody = 16 << 10
	MaxAPIBody      = 64 << 10
	MaxEventBody    = 512 << 10
)

var ErrUnauthorized = errors.New("unauthorized")

func BearerToken(request *http.Request) (string, bool) {
	value := request.Header.Get("Authorization")
	if len(value) < 8 || len(value) > 512 || !strings.HasPrefix(value, "Bearer ") {
		return "", false
	}
	token := strings.TrimSpace(value[len("Bearer "):])
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return "", false
	}
	return token, true
}

func TokenEqual(actual, expected string) bool {
	if actual == "" || expected == "" {
		return false
	}
	actualDigest := sha256.Sum256([]byte(actual))
	expectedDigest := sha256.Sum256([]byte(expected))
	return subtle.ConstantTimeCompare(actualDigest[:], expectedDigest[:]) == 1
}

func RequireBearer(request *http.Request, expected string) bool {
	actual, ok := BearerToken(request)
	return ok && TokenEqual(actual, expected)
}

func DecodeJSON(writer http.ResponseWriter, request *http.Request, destination any, limit int64) bool {
	mediaType, _, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		Error(writer, http.StatusUnsupportedMediaType, "unsupported_media_type")
		return false
	}
	reader := http.MaxBytesReader(writer, request.Body, limit)
	raw, err := io.ReadAll(reader)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			Error(writer, http.StatusRequestEntityTooLarge, "request_too_large")
		} else {
			Error(writer, http.StatusBadRequest, "invalid_request")
		}
		return false
	}
	if len(raw) == 0 || !utf8.Valid(raw) {
		Error(writer, http.StatusBadRequest, "invalid_request")
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return false
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		Error(writer, http.StatusBadRequest, "invalid_request")
		return false
	}
	return true
}

func JSON(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.WriteHeader(status)
	if err := json.NewEncoder(writer).Encode(value); err != nil {
		return
	}
}

func Error(writer http.ResponseWriter, status int, code string) {
	JSON(writer, status, map[string]any{"detail": map[string]string{"code": code}})
}

func Text(writer http.ResponseWriter, status int, body string) {
	writer.Header().Set("Content-Type", "text/plain; charset=utf-8")
	writer.WriteHeader(status)
	_, _ = io.WriteString(writer, body)
}

func Method(request *http.Request, allowed ...string) bool {
	for _, method := range allowed {
		if request.Method == method {
			return true
		}
	}
	return false
}

func Peer(request *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(request.RemoteAddr))
	if err == nil && net.ParseIP(host) != nil {
		return host
	}
	if ip := net.ParseIP(strings.TrimSpace(request.RemoteAddr)); ip != nil {
		return ip.String()
	}
	return "0.0.0.0"
}

func SecureHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Cache-Control", "no-store")
		writer.Header().Set("X-Content-Type-Options", "nosniff")
		writer.Header().Set("Referrer-Policy", "no-referrer")
		writer.Header().Set("X-Frame-Options", "DENY")
		writer.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		writer.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		next.ServeHTTP(writer, request)
	})
}

type Gate struct {
	slots chan struct{}
}

func NewGate(limit int) *Gate {
	return &Gate{slots: make(chan struct{}, limit)}
}

func (value *Gate) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		select {
		case value.slots <- struct{}{}:
			defer func() { <-value.slots }()
			next.ServeHTTP(writer, request)
		default:
			Error(writer, http.StatusServiceUnavailable, "concurrency_limit")
		}
	})
}

func NoRoute(writer http.ResponseWriter, _ *http.Request) {
	Error(writer, http.StatusNotFound, "not_found")
}
