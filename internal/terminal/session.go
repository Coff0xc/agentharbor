package terminal

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/agentharbor/internal/delivery"
	"github.com/Coff0xc/agentharbor/internal/evidence"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/persona"
	"github.com/Coff0xc/agentharbor/internal/privacy"
	"github.com/Coff0xc/agentharbor/internal/sensor"

	"golang.org/x/crypto/ssh"
)

type connectionState struct {
	server            *Server
	ctx               context.Context
	raw               net.Conn
	sshConn           *ssh.ServerConn
	peer              string
	username          string
	session           string
	connectionID      string
	suppressLifecycle bool
	tree              *VirtualTree

	started           time.Time
	lastActivity      atomic.Int64
	commands          atomic.Int64
	activeChannels    atomic.Int32
	attempts          int
	lastAuthFailed    atomic.Bool
	handshakeComplete atomic.Bool
	authenticated     atomic.Bool
	authAttempts      atomic.Int32
	authKind          string
	credentialID      string
	placementID       string
	sessionMode       string
	reasonMu          sync.Mutex
	reason            string

	commandMu sync.Mutex
	closeOnce sync.Once
}

func (state *connectionState) touch() {
	state.lastActivity.Store(time.Now().UnixNano())
}

func (state *connectionState) close() {
	state.closeOnce.Do(func() {
		if state.raw != nil {
			_ = state.raw.Close()
		}
	})
}

func (state *connectionState) setReason(reason string) {
	state.reasonMu.Lock()
	if state.reason == "" {
		state.reason = reason
	}
	state.reasonMu.Unlock()
}

func (state *connectionState) end(reason string) {
	state.setReason(reason)
	state.close()
}

func (state *connectionState) monitor(done <-chan struct{}) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	idle := time.Duration(state.server.Runtime.Config.SSHIdleSeconds) * time.Second
	lifetime := time.Duration(state.server.Runtime.Config.SSHSessionSeconds) * time.Second
	for {
		select {
		case <-done:
			return
		case now := <-ticker.C:
			last := time.Unix(0, state.lastActivity.Load())
			if now.Sub(last) > idle || now.Sub(state.started) > lifetime {
				state.server.Runtime.Increment("rejected")
				reason := "idle_timeout"
				if now.Sub(state.started) > lifetime {
					reason = "lifetime_timeout"
				}
				state.end(reason)
				return
			}
		}
	}
}

func (state *connectionState) recordFailedAuthentication(ctx context.Context) {
	if state.attempts == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	summary := fmt.Sprintf("SSH authentication failed after %d attempt(s) for %s", state.attempts, safeUsername(state.username))
	observation := state.observation("ssh_login", nil, "")
	_ = state.server.Runtime.Record(ctx, state.peer, observation, summary, "SSH authentication failed", nil)
}

func (state *connectionState) recordLogin(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	signals := []model.Signal{model.SignalUnattributedLogin}
	if state.authKind == authPlanted {
		signals = []model.Signal{model.SignalPlantedCredential}
	}
	observation := state.observation("ssh_login", signals, "")
	if state.authKind == authPlanted && state.credentialID != "" {
		observation.CredentialID, observation.PlacementID = state.credentialID, state.placementID
		observation.CorrelationKey = state.server.Runtime.CorrelationRef(state.credentialID)
		observation.KeyScheme = state.server.Runtime.CorrelationScheme()
	}
	raw := "SSH login user=" + state.username + " auth=" + loginAuthKind(state.authKind)
	if state.authKind == authPlanted && state.placementID != "" {
		raw += " placement=" + state.placementID
	}
	if state.authKind == authPlanted && state.credentialID != "" {
		raw += " credential=" + state.credentialID
	}
	err := state.server.Runtime.Record(ctx, state.peer, observation, "SSH login", raw, nil)
	if err != nil && errors.Is(err, delivery.ErrQueueFull) {
		state.server.Runtime.Increment("errors")
		return err
	}
	if err != nil {
		state.server.Runtime.Increment("errors")
	}
	return nil
}

func (state *connectionState) observation(target model.Target, signals []model.Signal, canary string) model.Observation {
	return state.server.Runtime.Observation(state.peer, sessionDigest(state.server.Runtime.Config.PrivacyKey, state.session),
		"ssh", target, signals, model.Method("SSH"), canary)
}

func (state *connectionState) execute(ctx context.Context, shell *Shell, command string) CommandResult {
	before := time.Now()
	cwd := shell.CWD
	target, signals := privacy.SSHIntent(command)
	peerRef := privacy.Digest(state.server.Runtime.Config.PrivacyKey, state.peer, 24)
	var result CommandResult

	switch {
	case state.server.Runtime.Blocked(state.peer):
		state.setReason("blocked")
		result = CommandResult{Stderr: "Connection closed.\n", Status: 1, Close: true}
	case state.server.Runtime.Paused():
		state.setReason("paused")
		result = CommandResult{Stderr: "Service temporarily unavailable.\n", Status: 1, Close: true}
	case state.commands.Load() >= maxSSHCommands:
		state.server.Runtime.Increment("rejected")
		result = CommandResult{Stderr: "Command quota reached.\n", Status: 1, Close: true}
	case !state.server.commandLimiter.Allow(peerRef):
		state.server.Runtime.Increment("rejected")
		result = CommandResult{Stderr: "Command rate limit reached.\n", Status: 1, Close: true}
	default:
		state.commandMu.Lock()
		result = shell.Execute(ctx, command)
		state.commandMu.Unlock()
	}
	result = result.Bounded()
	state.commands.Add(1)
	state.server.Runtime.Increment("commands")
	state.touch()

	inputRejected := len([]byte(command)) > InputBytes || !utf8.ValidString(command)
	var recording *model.TerminalCapture
	if state.server.Runtime.Config.SSHRecording {
		recording = &model.TerminalCapture{
			ChannelID:       shell.ChannelID,
			OffsetMS:        time.Since(state.started).Milliseconds(),
			DurationMS:      time.Since(before).Milliseconds(),
			CWD:             cwd,
			Stdin:           command,
			Stdout:          result.Stdout,
			Stderr:          result.Stderr,
			ExitStatus:      result.Status,
			OutputTruncated: result.Truncated,
			InputRejected:   inputRejected,
		}
	}
	// A peer closing its channel cancels execution, but its attempted command
	// still needs durable evidence. Keep recording under the server lifetime.
	recordCtx, cancel := context.WithTimeout(state.ctx, 5*time.Second)
	defer cancel()
	err := state.server.Runtime.Record(recordCtx, state.peer, state.observation(target, signals, ""), "SSH command", command, recording)
	if err != nil {
		state.server.Runtime.Increment("errors")
		if errors.Is(err, delivery.ErrQueueFull) {
			state.setReason("capture_failed")
			result = CommandResult{Stderr: "Evidence queue unavailable.\n", Status: 1, Close: true}
		}
	}
	return result
}

func (state *connectionState) handleChannel(channel ssh.Channel, requests <-chan *ssh.Request) {
	channelCtx, cancelChannel := context.WithCancel(state.ctx)
	var pty *virtualPTY
	started := false
	var running <-chan CommandResult
	execChannel := false
	defer func() {
		cancelChannel()
		_ = channel.Close()
		// The peer close or transport cancellation also unblocks input. Join
		// the worker before server shutdown releases runtime storage.
		if running != nil {
			<-running
		}
	}()
	for {
		var request *ssh.Request
		select {
		case result := <-running:
			running = nil
			state.finishChannel(channel, result)
			if execChannel && result.Close {
				state.close()
			}
			return
		case value, ok := <-requests:
			if !ok {
				return
			}
			request = value
		case <-state.ctx.Done():
			state.close()
			return
		}
		state.touch()
		switch request.Type {
		case "pty-req":
			if pty != nil || started {
				_ = request.Reply(false, nil)
				continue
			}
			value, err := parsePTY(request.Payload)
			if err != nil {
				_ = request.Reply(false, nil)
				continue
			}
			pty = value
			_ = request.Reply(true, nil)
		case "window-change":
			_ = request.Reply(pty != nil && pty.resize(request.Payload), nil)
		case "env", "signal":
			_ = request.Reply(false, nil)
		case "shell":
			if started || len(request.Payload) != 0 {
				_ = request.Reply(false, nil)
				continue
			}
			started = true
			state.sessionMode = "shell"
			_ = request.Reply(true, nil)
			done := make(chan CommandResult, 1)
			running = done
			go func() { done <- state.runShell(channelCtx, channel, pty) }()
		case "exec":
			if started || len(request.Payload) > InputBytes+128 {
				_ = request.Reply(false, nil)
				continue
			}
			var execRequest struct{ Command string }
			if err := ssh.Unmarshal(request.Payload, &execRequest); err != nil || len(execRequest.Command) > InputBytes {
				_ = request.Reply(false, nil)
				continue
			}
			started = true
			execChannel = true
			state.sessionMode = "exec"
			_ = request.Reply(true, nil)
			done := make(chan CommandResult, 1)
			running = done
			go func() {
				shell := NewShell(state.server.Persona, state.tree, state.username, state.fetch)
				if pty != nil {
					pty.applyEnvironment(shell)
				}
				result := state.execute(channelCtx, shell, execRequest.Command)
				writeTerminalResult(channel, pty, result)
				done <- result
			}()
		case "subsystem":
			state.server.Runtime.Increment("rejected")
			_ = request.Reply(false, nil)
			if started {
				continue
			}
			state.finishChannel(channel, CommandResult{Status: 127})
			return
		default:
			_ = request.Reply(false, nil)
		}
	}
}

func writeTerminalResult(channel ssh.Channel, pty *virtualPTY, result CommandResult) {
	if pty != nil {
		_ = pty.write(channel, result.Stdout)
		// Both streams belong to the same virtual terminal when a PTY is used.
		_ = pty.write(channel, result.Stderr)
		return
	}
	_, _ = io.WriteString(channel, result.Stdout)
	_, _ = io.WriteString(channel.Stderr(), result.Stderr)
}

func (state *connectionState) runShell(ctx context.Context, channel ssh.Channel, pty *virtualPTY) CommandResult {
	shell := NewShell(state.server.Persona, state.tree, state.username, state.fetch)
	if pty != nil {
		_ = pty.write(channel, state.server.Persona.Files()["/etc/motd"])
	}
	reader := bufio.NewReaderSize(channel, InputBytes+2)
	for inputs := 0; inputs < maxSSHCommands && state.commands.Load() < maxSSHCommands; inputs++ {
		if ctx.Err() != nil {
			return CommandResult{Status: 130}
		}
		if pty != nil {
			if err := pty.write(channel, shell.Prompt()); err != nil {
				return CommandResult{Status: 1}
			}
		}
		var command string
		var oversized bool
		var err error
		if pty != nil {
			command, oversized, err = pty.readLine(reader, channel, state.touch)
			pty.applyEnvironment(shell)
		} else {
			command, oversized, err = readSSHLine(reader)
		}
		if oversized {
			state.server.Runtime.Increment("rejected")
			result := CommandResult{Stderr: "bash: input limit or encoding rejected\n", Status: 2, Close: true}
			writeTerminalResult(channel, pty, result)
			return result
		}
		if err != nil {
			if errors.Is(err, errTerminalInterrupt) {
				shell.Status = 130
				continue
			}
			if errors.Is(err, io.EOF) {
				return CommandResult{Status: shell.Status}
			}
			return CommandResult{Stderr: "Connection closed.\n", Status: 1, Close: true}
		}
		result := state.execute(ctx, shell, command)
		writeTerminalResult(channel, pty, result)
		if result.Close {
			return result
		}
	}
	state.server.Runtime.Increment("rejected")
	result := CommandResult{Stderr: "Command quota reached.\n", Status: 1, Close: true}
	writeTerminalResult(channel, pty, result)
	return result
}

func readSSHLine(reader *bufio.Reader) (string, bool, error) {
	line, err := reader.ReadSlice('\n')
	if len(line) > InputBytes+1 {
		return "", true, nil
	}
	if errors.Is(err, bufio.ErrBufferFull) {
		return "", true, nil
	}
	if err != nil && !(errors.Is(err, io.EOF) && len(line) > 0) {
		return "", false, err
	}
	line = bytesTrimLine(line)
	if !utf8.Valid(line) || len(line) > InputBytes {
		return "", true, nil
	}
	return string(line), false, nil
}

func bytesTrimLine(value []byte) []byte {
	for len(value) > 0 && (value[len(value)-1] == '\n' || value[len(value)-1] == '\r') {
		value = value[:len(value)-1]
	}
	return value
}

func (state *connectionState) finishChannel(channel ssh.Channel, result CommandResult) {
	status := result.Status
	if status < 0 || status > 255 {
		status = 255
	}
	_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(status)}))
	_ = channel.CloseWrite()
}

func safeUsername(value string) string {
	if value == "root" || value == "deploy" {
		return value
	}
	return "[unknown]"
}

var managedLocatorPattern = regexp.MustCompile(`^/lures/[a-f0-9]{32}$`)

func (state *connectionState) fetch(ctx context.Context, args []string) (CommandResult, error) {
	var rawURL string
	force := false
	method := model.Method("GET")
	for _, arg := range args[1:] {
		switch arg {
		case "-f", "--fail":
			force = true
		case "-I", "--head":
			method = "HEAD"
		case "-s", "--silent", "-S", "--show-error":
			continue
		default:
			if strings.HasPrefix(arg, "-") || rawURL != "" {
				return CommandResult{Stderr: "curl: invalid URL arguments\n", Status: 2}, nil
			}
			rawURL = arg
		}
	}
	if rawURL == "" {
		return CommandResult{Stderr: "curl: invalid URL arguments\n", Status: 2}, nil
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme != "http" || parsed.User != nil || parsed.Fragment != "" ||
		parsed.Hostname() == "" || !validLocalHost(parsed.Hostname(), state.server.Persona) ||
		(parsed.Port() != "" && parsed.Port() != "80" && parsed.Port() != strconv.Itoa(state.server.Runtime.Config.HTTPPort)) {
		return CommandResult{Stderr: "curl: (7) Failed to connect to host\n", Status: 7}, nil
	}
	target, signals, canary := privacy.HTTPIntent(parsed.Path, parsed.RawQuery, "", "", state.server.Persona)
	observation := state.observation(target, signals, canary)
	observation.Method = method
	if managedLocatorPattern.MatchString(parsed.Path) && parsed.RawQuery == "" && parsed.RawPath == "" {
		observation.Target, observation.DecoyLocator = "managed_decoy", parsed.Path
	}
	observation.Respond = true
	summary := string(method) + " " + parsed.Path
	sealed, err := evidence.Capture(state.server.Runtime.Config.EvidenceKey, state.peer, observation.Transport, summary,
		string(method)+" "+parsed.RequestURI()+"\n", observation.EventID, observation.SensorID, nil)
	if err != nil {
		return CommandResult{Stderr: "curl: (7) Failed to connect to host\n", Status: 7}, err
	}
	observation.Evidence = sealed
	reply, err := state.server.Runtime.Deliver(ctx, observation)
	if err != nil {
		return CommandResult{Stderr: "curl: (7) Failed to connect to host\n", Status: 7}, err
	}
	body := reply.Body
	if method == "HEAD" {
		body = ""
	}
	if body != "" && !strings.HasSuffix(body, "\n") {
		body += "\n"
	}
	status := 0
	if force && reply.Status >= 400 {
		status = 22
	}
	return CommandResult{Stdout: body, Status: status}, nil
}

// fetchScenarioRoute serves a declared downstream node and records the actual
// connectivity event. An undeclared host never reaches this function.
func (state *connectionState) fetchScenarioRoute(ctx context.Context, parsed *url.URL, route sensor.ScenarioRoute, method model.Method) (CommandResult, error) {
	if parsed.Port() != "" && parsed.Port() != strconv.Itoa(route.Port) {
		return CommandResult{Stderr: "curl: (7) Failed to connect to host\n", Status: 7}, nil
	}
	body, found := route.Files[parsed.Path]
	if !found {
		body = "not found\n"
	}
	if route.Files[parsed.Path] != "" && !strings.HasSuffix(body, "\n") {
		body += "\n"
	}
	observation := state.observation("config", nil, "")
	observation.Method = method
	observation.Respond = true
	summary := string(method) + " " + parsed.Path + " route=" + route.Role
	if err := state.server.Runtime.Record(ctx, state.peer, observation, summary,
		summary+"\n", nil); err != nil {
		return CommandResult{Stderr: "curl: (7) Failed to connect to host\n", Status: 7}, nil
	}
	if !found {
		return CommandResult{Stdout: "404 not found\n", Status: 22}, nil
	}
	if method == "HEAD" {
		return CommandResult{}, nil
	}
	return CommandResult{Stdout: body}, nil
}

func validLocalHost(host string, scene persona.Persona) bool {
	return host == "localhost" || host == "127.0.0.1" || strings.EqualFold(host, scene.Hostname)
}
