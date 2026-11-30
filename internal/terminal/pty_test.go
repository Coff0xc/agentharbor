package terminal

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/config"
	"github.com/Coff0xc/agentharbor/internal/evidence"
	"github.com/Coff0xc/agentharbor/internal/fernet"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/persona"
	"github.com/Coff0xc/agentharbor/internal/sensor"
	"golang.org/x/crypto/ssh"
)

func encodedModes(values ...uint32) string {
	var result []byte
	for i := 0; i < len(values); i += 2 {
		result = append(result, byte(values[i]))
		result = binary.BigEndian.AppendUint32(result, values[i+1])
	}
	return string(append(result, 0))
}

func ptyPayload(modes string, columns, rows uint32) []byte {
	return ssh.Marshal(struct {
		Term                         string
		Columns, Rows, Width, Height uint32
		Modes                        string
	}{"xterm", columns, rows, 0, 0, modes})
}

func TestPTYModeParsingAndBounds(t *testing.T) {
	for _, modes := range []string{"\x35", "\x35\x00\x00\x00", encodedModes(ssh.ECHO, 2), encodedModes(ssh.VEOF, 256), "\x00trailing", strings.Repeat("a", 257)} {
		if _, err := parsePTY(ptyPayload(modes, 80, 24)); err == nil {
			t.Errorf("accepted malformed modes %q", modes)
		}
	}
	for _, payload := range [][]byte{nil, []byte{1}, append(ptyPayload("\x00", 80, 24), 1), ptyPayload("\x00", 1001, 24)} {
		if _, err := parsePTY(payload); err == nil {
			t.Errorf("accepted malformed pty payload %x", payload)
		}
	}
	p, err := parsePTY(ptyPayload(encodedModes(159, 42, ssh.ECHO, 0), 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	if p.modes.echo || p.columns.Load() != 80 || p.rows.Load() != 24 {
		t.Fatal("mode or zero-dimension handling failed")
	}
	if _, err := parseTerminalModes("\xa0\x01"); err != nil {
		t.Fatal("future opcode must stop parsing")
	}
	if p.resize([]byte{1}) || p.resize(append(ssh.Marshal(struct{ A, B, C, D uint32 }{80, 24, 0, 0}), 0)) {
		t.Fatal("malformed resize accepted")
	}
	if !p.resize(ssh.Marshal(struct{ A, B, C, D uint32 }{132, 50, 0, 0})) || !p.resize(ssh.Marshal(struct{ A, B, C, D uint32 }{})) || p.columns.Load() != 132 || p.rows.Load() != 50 {
		t.Fatal("resize or zero-dimension semantics failed")
	}
}

func TestPTYCanonicalInputAndEcho(t *testing.T) {
	for _, test := range []struct{ name, input, modes, want, echo string }{
		{"carriage-return", "echo ready\r", "\x00", "echo ready", "echo ready\r\n"},
		{"no-echo", "echo ready\n", encodedModes(ssh.ECHO, 0), "echo ready", ""},
		{"erase", "echo markex\x7fr\r", encodedModes(ssh.ECHO, 0), "echo marker", ""},
		{"erase-utf8", "echo 文字\x7f章\n", encodedModes(ssh.ECHO, 0), "echo 文章", ""},
		{"kill", "echo discarded\x15echo kept\n", encodedModes(ssh.ECHO, 0), "echo kept", ""},
		{"eof-after-text", "echo ready\x04", encodedModes(ssh.ECHO, 0), "echo ready", ""},
		{"raw-keeps-erase", "echo x\x7f\n", encodedModes(ssh.ECHO, 0, ssh.ICANON, 0), "echo x\x7f", ""},
		{"configured-erase", "echo xy~z\n", encodedModes(ssh.ECHO, 0, ssh.VERASE, '~'), "echo xz", ""},
		{"ignore-cr", "echo\r ready\n", encodedModes(ssh.ECHO, 0, ssh.IGNCR, 1), "echo ready", ""},
		{"echo-newline", "echo ready\n", encodedModes(ssh.ECHO, 0, ssh.ECHONL, 1), "echo ready", "\r\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			p, err := parsePTY(ptyPayload(test.modes, 80, 24))
			if err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			line, over, err := p.readLine(bufio.NewReader(strings.NewReader(test.input)), &out, nil)
			if err != nil || over || line != test.want || out.String() != test.echo {
				t.Fatalf("line=%q over=%v err=%v echo=%q", line, over, err, out.String())
			}
		})
	}
	p, _ := parsePTY(ptyPayload(encodedModes(ssh.ECHO, 0), 80, 24))
	r := bufio.NewReader(strings.NewReader("one\r\ntwo\n\x04"))
	for _, want := range []string{"one", "two"} {
		got, over, err := p.readLine(r, io.Discard, nil)
		if got != want || over || err != nil {
			t.Fatalf("CRLF read: %q %v %v", got, over, err)
		}
	}
	if _, _, err := p.readLine(r, io.Discard, nil); !errors.Is(err, io.EOF) {
		t.Fatal("Ctrl-D on empty line did not end input")
	}
}

func TestPTYRejectsUnboundedOrInvalidInput(t *testing.T) {
	for _, input := range []string{strings.Repeat("a", InputBytes+1) + "\n", strings.Repeat("\r", InputBytes*8), strings.Repeat("a\x7f", InputBytes*4), "\xff\n"} {
		p, _ := parsePTY(ptyPayload(encodedModes(ssh.ECHO, 0, ssh.IGNCR, 1), 80, 24))
		if _, over, err := p.readLine(bufio.NewReader(strings.NewReader(input)), io.Discard, nil); err != nil || !over {
			t.Fatalf("input len=%d over=%v err=%v", len(input), over, err)
		}
	}
}

func newPTYClient(t *testing.T) (*ssh.Client, context.CancelFunc) {
	client, cancel, _ := newPTYClientWithControl(t, &capturedControl{})
	return client, cancel
}

func newPTYClientWithControl(t *testing.T, control http.Handler) (*ssh.Client, context.CancelFunc, string) {
	t.Helper()
	hub := httptest.NewServer(control)
	t.Cleanup(hub.Close)
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.SensorID = "pty-test-ssh"
	cfg.SensorToken = strings.Repeat("s", 40)
	cfg.PrivacyKey = strings.Repeat("p", 40)
	cfg.ControlURL = hub.URL
	var err error
	cfg.EvidenceKey, err = fernet.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := sensor.NewTerminal(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runtime.Close() })
	if err = runtime.Synchronize(context.Background()); err != nil {
		t.Fatal(err)
	}
	server, err := NewServer(runtime)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := server.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx, addr.String()) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("server shutdown timed out")
		}
	})
	client, err := ssh.Dial("tcp", addr.String(), &ssh.ClientConfig{User: "root", Auth: []ssh.AuthMethod{ssh.Password("synthetic-pty-test")}, HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client, cancel, cfg.EvidenceKey
}

func waitSession(t *testing.T, session *ssh.Session) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- session.Wait() }()
	select {
	case err := <-done:
		return err
	case <-time.After(3 * time.Second):
		_ = session.Close()
		t.Fatal("session did not finish")
		return nil
	}
}

func TestSSHPTYRealClientInput(t *testing.T) {
	for _, test := range []struct {
		name, input, want string
		halfClose         bool
	}{
		{"carriage-erase-eof", "echo markex\x7fr\r\x04", "marker\r\n", false},
		{"interrupt-recover", "echo discarded\x03echo survived\rexit\r", "survived\r\n", false},
		{"half-close", "echo half-close\n", "half-close\r\n", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			client, _ := newPTYClient(t)
			session, err := client.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			defer session.Close()
			if err = session.RequestPty("xterm", 24, 80, ssh.TerminalModes{ssh.ECHO: 0, ssh.ICANON: 1}); err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			session.Stdout = &output
			var stderr bytes.Buffer
			session.Stderr = &stderr
			if test.halfClose {
				session.Stdin = strings.NewReader(test.input)
				if err = session.Shell(); err != nil {
					t.Fatal(err)
				}
			} else {
				input, err := session.StdinPipe()
				if err != nil {
					t.Fatal(err)
				}
				if err = session.Shell(); err != nil {
					t.Fatal(err)
				}
				if _, err = io.WriteString(input, test.input); err != nil {
					t.Fatal(err)
				}
			}
			if err = waitSession(t, session); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(output.String(), test.want) || strings.Contains(output.String(), "echo ") || strings.Contains(output.String(), "discarded") {
				t.Fatalf("unexpected output %q", output.String())
			}
			if stderr.Len() != 0 {
				t.Fatalf("PTY output used a separate stderr stream: %q", stderr.String())
			}
		})
	}
}

func TestSSHPTYResizeDuringShell(t *testing.T) {
	client, _ := newPTYClient(t)
	channel, requests, err := client.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer channel.Close()
	go ssh.DiscardRequests(requests)
	for _, request := range []struct {
		name    string
		payload []byte
		want    bool
	}{
		{"pty-req", ptyPayload("\x35", 80, 24), false},
		{"pty-req", ptyPayload(encodedModes(ssh.ECHO, 0), 80, 24), true},
		{"shell", []byte{1}, false},
		{"shell", nil, true},
		{"window-change", []byte{1}, false},
		{"window-change", ssh.Marshal(struct{ Columns, Rows, Width, Height uint32 }{132, 50, 0, 0}), true},
		{"pty-req", ptyPayload("\x00", 80, 24), false},
	} {
		type reply struct {
			ok  bool
			err error
		}
		done := make(chan reply, 1)
		go func() { ok, err := channel.SendRequest(request.name, true, request.payload); done <- reply{ok, err} }()
		select {
		case got := <-done:
			if got.err != nil || got.ok != request.want {
				t.Fatalf("%s: %+v", request.name, got)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%s blocked while shell was running", request.name)
		}
	}
	if _, err = io.WriteString(channel, "echo $COLUMNS $LINES $TERM\rexit\r"); err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(channel)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "132 50 xterm\r\n") {
		t.Fatalf("resize not reflected: %q", out)
	}
}

func TestSSHPTYInputLimitClosesOnlyItsChannel(t *testing.T) {
	client, _ := newPTYClient(t)
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err = session.RequestPty("xterm", 24, 80, ssh.TerminalModes{ssh.ECHO: 0}); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	session.Stdout = &output
	session.Stdin = strings.NewReader(strings.Repeat("x", InputBytes+1) + "\n")
	if err = session.Shell(); err != nil {
		t.Fatal(err)
	}
	err = waitSession(t, session)
	var exit *ssh.ExitError
	if !errors.As(err, &exit) || exit.ExitStatus() != 2 || !strings.Contains(output.String(), "input limit") {
		t.Fatalf("unbounded input: err=%v output=%q", err, output.String())
	}
	next, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	got, err := next.CombinedOutput("echo connection-retained")
	if err != nil || string(got) != "connection-retained\n" {
		t.Fatalf("channel failure killed connection: %q %v", got, err)
	}
}

func TestSSHPTYCancellationWhileWaitingForInput(t *testing.T) {
	client, cancel := newPTYClient(t)
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err = session.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	if _, err = session.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	if err = session.Shell(); err != nil {
		t.Fatal(err)
	}
	cancel()
	_ = waitSession(t, session)
}

func TestSSUsesPersonaPorts(t *testing.T) {
	scene := persona.FromSeed(strings.Repeat("e", 64), 22022, 18080)
	shell := NewShell(scene, NewTree(scene), "root", nil)
	got := shell.Execute(context.Background(), "ss -lnt")
	if got.Status != 0 || !strings.Contains(got.Stdout, "0.0.0.0:22022 ") || !strings.Contains(got.Stdout, "127.0.0.1:18080 ") {
		t.Fatalf("inconsistent listeners: %+v", got)
	}
}

func TestSSHClosedChannelCancelsFetchAndKeepsSiblingAndEvidence(t *testing.T) {
	for _, interactive := range []bool{false, true} {
		name := "exec"
		if interactive {
			name = "shell"
		}
		t.Run(name, func(t *testing.T) {
			started, canceled := make(chan struct{}), make(chan struct{})
			var configAttempts, laterFetches atomic.Int32
			control := &capturedControl{}
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
					w.WriteHeader(400)
					return
				}
				r.Body = io.NopCloser(bytes.NewReader(raw))
				if r.URL.Path == "/internal/v1/interact" {
					var observation model.Observation
					if err := json.Unmarshal(raw, &observation); err != nil {
						t.Error(err)
						w.WriteHeader(400)
						return
					}
					if observation.Respond && observation.Target == "status" {
						laterFetches.Add(1)
					}
					if observation.Respond && observation.Target == "config" && configAttempts.Add(1) == 1 {
						close(started)
						<-r.Context().Done()
						close(canceled)
						return
					}
				}
				// An already queued first request may replay for evidence delivery.
				control.ServeHTTP(w, r)
			})
			client, _, key := newPTYClientWithControl(t, handler)
			session, err := client.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			command := "curl http://localhost/config.json; curl http://localhost/status; echo abandoned > /tmp/review-canceled"
			if interactive {
				if err := session.RequestPty("xterm", 24, 80, ssh.TerminalModes{ssh.ECHO: 0}); err != nil {
					t.Fatal(err)
				}
				input, err := session.StdinPipe()
				if err != nil {
					t.Fatal(err)
				}
				if err := session.Shell(); err != nil {
					t.Fatal(err)
				}
				if _, err := io.WriteString(input, command+"\r"); err != nil {
					t.Fatal(err)
				}
			} else if err := session.Start(command); err != nil {
				t.Fatal(err)
			}
			select {
			case <-started:
			case <-time.After(3 * time.Second):
				t.Fatal("fetch did not start")
			}
			if err := session.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case <-canceled:
			case <-time.After(3 * time.Second):
				t.Fatal("closing a channel did not cancel its control request")
			}
			sibling, err := client.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			defer sibling.Close()
			var output bytes.Buffer
			sibling.Stdout = &output
			if err := sibling.Start("cat /tmp/review-canceled; echo sibling-alive"); err != nil {
				t.Fatal(err)
			}
			if err := waitSession(t, sibling); err != nil {
				t.Fatal(err)
			}
			if output.String() != "sibling-alive\n" || laterFetches.Load() != 0 {
				t.Fatalf("closed channel continued or affected sibling: output=%q later_fetches=%d", output.String(), laterFetches.Load())
			}
			deadline := time.Now().Add(3 * time.Second)
			for {
				control.mu.Lock()
				observations := append([]model.Observation(nil), control.observations...)
				control.mu.Unlock()
				found := false
				for _, observation := range observations {
					opened, err := evidence.Open(key, observation.Evidence)
					if err == nil && opened.Terminal != nil && opened.Terminal.Stdin == command {
						if opened.Terminal.ExitStatus != 130 {
							t.Fatalf("cancellation reported as status %d", opened.Terminal.ExitStatus)
						}
						found = true
					}
				}
				if found {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("canceled command evidence missing")
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
}

func TestShellCancellationStopsGroupsAndPipelines(t *testing.T) {
	for _, command := range []string{"curl http://localhost/config.json; echo changed > /tmp/canceled", "curl http://localhost/config.json | cat > /tmp/canceled"} {
		t.Run(command, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			scene := persona.FromSeed(strings.Repeat("e", 64), 2222, 8080)
			shell := NewShell(scene, NewTree(scene), "root", func(context.Context, []string) (CommandResult, error) {
				cancel()
				return CommandResult{Stdout: "synthetic"}, nil
			})
			result := shell.Execute(ctx, command)
			if result.Status != 130 || result.Close {
				t.Fatalf("cancellation status: %+v", result)
			}
			if _, err := shell.Tree.Read("/tmp/canceled"); err == nil {
				t.Fatal("command after cancellation modified virtual tree")
			}
			if got := shell.Execute(ctx, "echo changed > /tmp/canceled"); got.Status != 130 {
				t.Fatal("already canceled context executed")
			}
		})
	}
}
