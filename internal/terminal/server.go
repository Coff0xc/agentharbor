package terminal

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/agentharbor/internal/delivery"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/persona"
	"github.com/Coff0xc/agentharbor/internal/privacy"
	"github.com/Coff0xc/agentharbor/internal/scenario"
	"github.com/Coff0xc/agentharbor/internal/sensor"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"
)

const (
	sshServerVersion  = "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"
	sshHandshakeLimit = 20 * time.Second
	maxSSHChannels    = 4
	maxSSHCommands    = 1000
)

var (
	errSSHClosing     = errors.New("SSH server is closing")
	errAlreadyServing = errors.New("SSH server is already serving")
)

// Server owns the independent SSH sensor listener. It never executes host
// commands or exposes host network channels.
type Server struct {
	Runtime *sensor.Runtime
	Persona persona.Persona
	// Credentials are SHA-256 hashes of planted synthetic keys. Plaintext is never stored here.
	Credentials []scenario.Credential

	signers          []ssh.Signer
	authLimiter      *delivery.RateLimiter
	commandLimiter   *delivery.RateLimiter
	lifecycleLimiter *delivery.RateLimiter

	listenerMu sync.Mutex
	listener   net.Listener
	serving    bool
	closed     atomic.Bool
	runCtx     context.Context
	active     atomic.Int64
	conns      sync.Map
	acceptWG   sync.WaitGroup
	connWG     sync.WaitGroup
	closeOnce  sync.Once
}

func NewServer(runtime *sensor.Runtime) (*Server, error) {
	if runtime == nil {
		return nil, errors.New("terminal runtime is required")
	}
	if err := runtime.Config.RequireSecrets("terminal"); err != nil {
		return nil, err
	}
	signers, err := loadHostSigners(runtime.Config.StateDir)
	if err != nil {
		return nil, err
	}
	return &Server{
		Runtime: runtime, Persona: runtime.Persona, signers: signers,
		// The runtime is the single source of planted credentials; a caller that
		// loads them into the runtime must not silently miss attribution.
		Credentials:      append([]scenario.Credential(nil), runtime.Credentials...),
		authLimiter:      delivery.NewRateLimiter(runtime.Config.RequestsPerMinute),
		commandLimiter:   delivery.NewRateLimiter(runtime.Config.RequestsPerMinute * 2),
		lifecycleLimiter: delivery.NewRateLimiter(runtime.Config.RequestsPerMinute),
	}, nil
}

// Listen binds the configured SSH port. Port zero is accepted for tests and
// for embedding callers that need an ephemeral listener.
func (value *Server) Listen(address string) (net.Addr, error) {
	value.listenerMu.Lock()
	defer value.listenerMu.Unlock()
	return value.listenLocked(address)
}

func (value *Server) listenLocked(address string) (net.Addr, error) {
	if value.closed.Load() {
		return nil, errSSHClosing
	}
	if value.listener != nil {
		return value.listener.Addr(), nil
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	value.listener = listener
	return listener.Addr(), nil
}

// Serve waits for the context, then closes the listener and all active SSH
// transports. Callers must close Runtime separately after Serve returns.
func (value *Server) Serve(ctx context.Context, address string) error {
	value.listenerMu.Lock()
	if value.serving {
		value.listenerMu.Unlock()
		return errAlreadyServing
	}
	if _, err := value.listenLocked(address); err != nil {
		value.listenerMu.Unlock()
		return err
	}
	listener := value.listener
	value.serving = true
	value.runCtx = ctx
	// Shutdown takes this same lock before waiting, so no accept loop can be
	// added after its Wait observes an empty group.
	value.acceptWG.Add(1)
	value.listenerMu.Unlock()
	value.Runtime.SetListening(true)
	defer value.Runtime.SetListening(false)

	errCh := make(chan error, 1)
	go func() {
		defer value.acceptWG.Done()
		errCh <- value.acceptLoop(listener)
	}()

	select {
	case err := <-errCh:
		if errors.Is(err, net.ErrClosed) || errors.Is(err, errSSHClosing) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return value.Shutdown(shutdownCtx)
	}
}

func (value *Server) Addr() net.Addr {
	value.listenerMu.Lock()
	defer value.listenerMu.Unlock()
	if value.listener == nil {
		return nil
	}
	return value.listener.Addr()
}

func (value *Server) acceptLoop(listener net.Listener) error {
	for {
		raw, err := listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			var networkError net.Error
			if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) ||
				(errors.As(err, &networkError) && networkError.Timeout()) {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		peer := addressHost(raw.RemoteAddr())
		state := &connectionState{
			server: value, raw: raw, peer: peer, username: "root", connectionID: uuid.NewString(),
			session: strings.ReplaceAll(uuid.NewString(), "-", ""), started: time.Now(),
		}
		state.touch()
		if value.Runtime.Config.SSHLifecycle && !value.lifecycleLimiter.Allow(privacy.Digest(value.Runtime.Config.PrivacyKey, peer, 24)) {
			state.suppressLifecycle = true
			value.Runtime.LifecycleAdmissionLimited()
		}
		state.recordLifecycle("connected")
		reason := ""
		switch {
		case value.closed.Load():
			reason = "server_shutdown"
		case value.Runtime.Blocked(peer):
			reason = "blocked"
		case value.Runtime.Paused():
			reason = "paused"
		case value.active.Load() >= int64(value.Runtime.Config.SSHConnections):
			reason = "capacity"
		}
		if reason != "" {
			value.Runtime.Increment("rejected")
			state.end(reason)
			state.recordLifecycle("closed")
			continue
		}
		value.active.Add(1)
		value.Runtime.SetConnections(value.active.Load())
		value.conns.Store(raw, state)
		if value.closed.Load() {
			state.end("server_shutdown")
		}
		value.connWG.Add(1)
		go func() {
			defer value.connWG.Done()
			defer func() {
				value.conns.Delete(raw)
				value.active.Add(-1)
				value.Runtime.SetConnections(value.active.Load())
			}()
			value.handle(state)
		}()
	}
}

func (value *Server) Shutdown(ctx context.Context) error {
	var closeErr error
	value.closeOnce.Do(func() {
		value.closed.Store(true)
		value.listenerMu.Lock()
		listener := value.listener
		value.listenerMu.Unlock()
		if listener != nil {
			if err := listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				closeErr = err
			}
		}
		value.conns.Range(func(_, item any) bool {
			if state, ok := item.(*connectionState); ok {
				state.end("server_shutdown")
			}
			return true
		})
	})
	done := make(chan struct{})
	go func() {
		value.acceptWG.Wait()
		value.connWG.Wait()
		close(done)
	}()
	select {
	case <-done:
		return closeErr
	case <-ctx.Done():
		if closeErr != nil {
			return errors.Join(closeErr, ctx.Err())
		}
		return ctx.Err()
	}
}

func (value *Server) handle(state *connectionState) {
	value.listenerMu.Lock()
	runCtx := value.runCtx
	value.listenerMu.Unlock()
	if runCtx == nil {
		runCtx = context.Background()
	}
	state.ctx, state.tree = runCtx, NewTree(value.Persona)
	raw := state.raw
	defer func() {
		state.close()
		state.recordLifecycle("closed")
	}()

	handshakeDeadline := time.Now().Add(sshHandshakeLimit)
	_ = raw.SetDeadline(handshakeDeadline)
	handshakeConn, err := acceptSSHIdent(raw, handshakeDeadline)
	if err != nil {
		value.Runtime.Increment("rejected")
		reason := "handshake_failed"
		var networkError net.Error
		if errors.As(err, &networkError) && networkError.Timeout() {
			reason = "handshake_timeout"
		}
		state.setReason(reason)
		slog.Debug("ssh_connection_closed", "component", "terminal", "reason", reason)
		return
	}
	serverConfig := value.sshConfig(state)
	serverConn, channels, requests, err := ssh.NewServerConn(handshakeConn, serverConfig)
	if err != nil {
		value.Runtime.Increment("rejected")
		state.recordFailedAuthentication(state.ctx)
		reason := "handshake_failed"
		var networkError net.Error
		switch {
		case value.closed.Load() || state.ctx.Err() != nil:
			reason = "server_shutdown"
		case state.lastAuthFailed.Load():
			reason = "authentication_failed"
		case errors.As(err, &networkError) && networkError.Timeout():
			reason = "handshake_timeout"
		case state.handshakeComplete.Load():
			reason = "authentication_incomplete"
		}
		state.setReason(reason)
		slog.Debug("ssh_connection_closed", "component", "terminal", "reason", reason)
		return
	}
	state.handshakeComplete.Store(true)
	state.authenticated.Store(true)
	state.recordLifecycle("authenticated")
	state.sshConn = serverConn
	_ = raw.SetDeadline(time.Time{})
	state.username = serverConn.User()
	if state.username != "root" && state.username != "deploy" {
		_ = serverConn.Close()
		return
	}
	if state.recordLogin(state.ctx) != nil {
		state.setReason("capture_failed")
		_ = serverConn.Close()
		return
	}

	timerDone := make(chan struct{})
	defer close(timerDone)
	go state.monitor(timerDone)

	var localWG sync.WaitGroup
	globalDone := make(chan struct{})
	localWG.Add(1)
	go func() {
		defer localWG.Done()
		defer close(globalDone)
		for request := range requests {
			state.touch()
			switch request.Type {
			case "keepalive@openssh.com":
				_ = request.Reply(true, nil)
			default:
				_ = request.Reply(false, nil)
			}
		}
	}()

	for incoming := range channels {
		state.touch()
		if incoming.ChannelType() != "session" {
			value.Runtime.Increment("rejected")
			_ = incoming.Reject(ssh.Prohibited, "Network forwarding and subsystems are disabled")
			continue
		}
		if state.activeChannels.Load() >= maxSSHChannels {
			value.Runtime.Increment("rejected")
			_ = incoming.Reject(ssh.ResourceShortage, "Session channel limit reached")
			continue
		}
		channel, channelRequests, err := incoming.Accept()
		if err != nil {
			value.Runtime.Increment("errors")
			continue
		}
		state.activeChannels.Add(1)
		localWG.Add(1)
		go func() {
			defer localWG.Done()
			defer state.activeChannels.Add(-1)
			state.handleChannel(channel, channelRequests)
		}()
	}
	localWG.Wait()
	<-globalDone
	if err := serverConn.Wait(); err == nil || errors.Is(err, io.EOF) {
		state.setReason("client_closed")
	} else {
		state.setReason("transport_closed")
	}
}

func (value *Server) sshConfig(state *connectionState) *ssh.ServerConfig {
	config := &ssh.ServerConfig{
		Config: ssh.Config{
			KeyExchanges: []string{
				"curve25519-sha256", "curve25519-sha256@libssh.org",
				"ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
				"diffie-hellman-group14-sha256",
			},
			Ciphers: []string{
				"chacha20-poly1305@openssh.com", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com",
				"aes128-ctr", "aes192-ctr", "aes256-ctr",
			},
			MACs: []string{
				"hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com",
				"hmac-sha2-256", "hmac-sha2-512",
			},
		},
		MaxAuthTries:  5,
		ServerVersion: sshServerVersion,
		PreAuthConnCallback: func(ssh.ServerPreAuthConn) {
			state.handshakeComplete.Store(true)
		},
		PasswordCallback: func(metadata ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			state.touch()
			state.attempts++
			state.username = metadata.User()
			peerRef := privacy.Digest(value.Runtime.Config.PrivacyKey, state.peer, 24)
			if state.attempts > 5 || !value.authLimiter.Allow(peerRef) ||
				value.Runtime.Paused() || value.Runtime.Blocked(state.peer) {
				value.Runtime.Increment("rejected")
				return nil, errors.New("authentication rejected")
			}
			if !utf8.ValidString(metadata.User()) || len(metadata.User()) > 128 ||
				(metadata.User() != "root" && metadata.User() != "deploy") ||
				len(password) == 0 || len(password) > 4096 || !utf8.Valid(password) {
				return nil, errors.New("authentication rejected")
			}
			match := matchPlantedPassword(value.Credentials, password, time.Now().UTC())
			state.authKind, state.credentialID, state.placementID = match.Kind, match.CredentialID, match.PlacementID
			return &ssh.Permissions{Extensions: map[string]string{
				"username": metadata.User(), "auth_kind": match.Kind,
				"credential_id": match.CredentialID, "placement_id": match.PlacementID,
			}}, nil
		},
		AuthLogCallback: func(_ ssh.ConnMetadata, method string, err error) {
			if method != "none" {
				state.authAttempts.Add(1)
				if err != nil {
					state.lastAuthFailed.Store(true)
				}
			}
		},
	}
	for _, signer := range value.signers {
		config.AddHostKey(signer)
	}
	return config
}

func (state *connectionState) recordLifecycle(stage string) {
	if state.suppressLifecycle {
		return
	}
	phase := model.SSHLifecycle{ConnectionID: state.connectionID, Stage: stage}
	if stage != "connected" {
		phase.DurationMS = time.Since(state.started).Milliseconds()
		phase.AuthAttempts = int(state.authAttempts.Load())
		phase.HandshakeComplete, phase.Authenticated = state.handshakeComplete.Load(), state.authenticated.Load()
	}
	if stage == "closed" {
		phase.Commands = state.commands.Load()
		state.reasonMu.Lock()
		phase.Reason = state.reason
		state.reasonMu.Unlock()
		if phase.Reason == "" {
			phase.Reason = "transport_closed"
		}
		phase.SessionMode = state.sessionMode
	}
	// Shutdown still needs a bounded local write after the serving context is canceled.
	_ = state.server.Runtime.QueueSSHLifecycle(context.Background(), state.peer,
		sessionDigest(state.server.Runtime.Config.PrivacyKey, state.session), phase)
}

func addressHost(address net.Addr) string {
	if address == nil {
		return "0.0.0.0"
	}
	host, _, err := net.SplitHostPort(address.String())
	if err == nil {
		if ip := net.ParseIP(host); ip != nil {
			return ip.String()
		}
		return host
	}
	if ip := net.ParseIP(address.String()); ip != nil {
		return ip.String()
	}
	return "0.0.0.0"
}

func sessionDigest(key, session string) string {
	return privacy.Digest(key, "terminal:"+session, 64)
}
