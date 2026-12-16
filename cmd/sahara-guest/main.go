// Command sahara-guest runs inside the high-interaction VM. It tails sshd and
// nginx logs and reports HMAC-signed events to the host ingest. It never
// sends planted plaintext.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Coff0xc/sahara/internal/hivm"
)

type config struct {
	IngestURL string `json:"ingest_url"`
	Token     string `json:"token"`
}

func main() {
	path := "/etc/sahara-guest.json"
	if len(os.Args) > 1 {
		path = os.Args[1]
	}
	if err := run(path); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var cfg config
	if err := json.Unmarshal(raw, &cfg); err != nil || cfg.IngestURL == "" || cfg.Token == "" {
		return fmt.Errorf("invalid guest config")
	}
	auth, err := tail("/var/log/auth.log")
	if err != nil {
		return err
	}
	defer auth.Close()
	access, err := tail("/var/log/nginx/access.log")
	if err != nil {
		access = nil
	} else {
		defer access.Close()
	}
	buf := make([]byte, 4096)
	for {
		if err := drain(auth, buf, func(line string) { reportAuth(cfg, line) }); err != nil && err != io.EOF {
			return err
		}
		if access != nil {
			if err := drain(access, buf, func(line string) { reportHTTP(cfg, line) }); err != nil && err != io.EOF {
				return err
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func tail(path string) (*os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	_, err = f.Seek(0, io.SeekEnd)
	return f, err
}

func drain(f *os.File, buf []byte, each func(string)) error {
	n, err := f.Read(buf)
	if n == 0 {
		return err
	}
	for _, line := range strings.Split(string(buf[:n]), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			each(line)
		}
	}
	return nil
}

func reportAuth(cfg config, line string) {
	ok := strings.Contains(line, "Accepted password") || strings.Contains(line, "Accepted publickey")
	fail := strings.Contains(line, "Failed password") || strings.Contains(line, "Invalid user")
	if !ok && !fail {
		return
	}
	fields := map[string]string{"ok": "false", "line": clip(line, 240)}
	if ok {
		fields["ok"] = "true"
	}
	if user := between(line, " for ", " from "); user != "" {
		fields["user"] = user
	}
	post(cfg, hivm.Event{Kind: "ssh_auth", At: time.Now().UTC(), GuestHost: hivm.Hostname, Fields: fields})
}

func reportHTTP(cfg config, line string) {
	post(cfg, hivm.Event{Kind: "http_access", At: time.Now().UTC(), GuestHost: hivm.Hostname, Fields: map[string]string{"line": clip(line, 240)}})
}

func post(cfg config, event hivm.Event) {
	body, err := json.Marshal(event)
	if err != nil {
		return
	}
	req, err := http.NewRequest(http.MethodPost, cfg.IngestURL, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-SAHARA-Guest-MAC", hivm.Sign(cfg.Token, body))
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
}

func between(s, a, b string) string {
	i := strings.Index(s, a)
	if i < 0 {
		return ""
	}
	s = s[i+len(a):]
	j := strings.Index(s, b)
	if j < 0 {
		return s
	}
	return s[:j]
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
