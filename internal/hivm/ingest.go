package hivm

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"sync"
	"time"
)

// Event is one guest observation. The guest agent never sends plaintext keys.
type Event struct {
	Kind      string            `json:"kind"`
	At        time.Time         `json:"at"`
	Fields    map[string]string `json:"fields,omitempty"`
	GuestHost string            `json:"guest_host,omitempty"`
}

// Ingest verifies HMAC-SHA256(token, body) and appends JSONL. Forged events
// are rejected; this is the referee for SSH accepts and CMS logins.
type Ingest struct {
	Token string
	Path  string
	Now   func() time.Time

	mu sync.Mutex
}

func (value *Ingest) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<16))
		if err != nil {
			http.Error(w, "body", http.StatusBadRequest)
			return
		}
		if !validMAC(value.Token, body, r.Header.Get("X-SAHARA-Guest-MAC")) {
			http.Error(w, "mac", http.StatusUnauthorized)
			return
		}
		var event Event
		if err := json.Unmarshal(body, &event); err != nil || event.Kind == "" {
			http.Error(w, "json", http.StatusBadRequest)
			return
		}
		if event.At.IsZero() {
			now := time.Now
			if value.Now != nil {
				now = value.Now
			}
			event.At = now().UTC()
		}
		if err := value.append(event); err != nil {
			http.Error(w, "store", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

func (value *Ingest) append(event Event) error {
	value.mu.Lock()
	defer value.mu.Unlock()
	raw, err := json.Marshal(event)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(value.Path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(raw, '\n'))
	return err
}

func validMAC(token string, body []byte, presented string) bool {
	if token == "" || presented == "" {
		return false
	}
	mac := hmac.New(sha256.New, []byte(token))
	_, _ = mac.Write(body)
	want := hex.EncodeToString(mac.Sum(nil))
	got, err := hex.DecodeString(presented)
	if err != nil {
		return false
	}
	wantRaw, err := hex.DecodeString(want)
	if err != nil || len(got) != len(wantRaw) {
		return false
	}
	return hmac.Equal(got, wantRaw)
}

// Sign is used by the guest agent.
func Sign(token string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(token))
	_, _ = mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}
