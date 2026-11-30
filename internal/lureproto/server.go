// Package lureproto implements low-interaction Redis, FTP, MySQL and SMTP
// listeners that capture authentication attempts and match planted scenario
// credentials. Unmatched plaintext is never stored.
package lureproto

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/privacy"
	"github.com/Coff0xc/agentharbor/internal/scenario"
	"github.com/Coff0xc/agentharbor/internal/sensor"
)

const (
	maxLine      = 512
	maxCommand   = 8192
	maxConn      = 64
	readDeadline = 8 * time.Second
)

type bound struct {
	kind     string
	listener net.Listener
}

// Server hosts optional lure protocol listeners on the HTTP sensor process.
type Server struct {
	Runtime *sensor.Runtime
	now     func() time.Time

	mu        sync.Mutex
	bound     []bound
	inflight  chan struct{}
	closeOnce sync.Once
}

// Bind names host:port for each lure. An empty address disables that protocol.
// Port 0 is allowed and lets the kernel assign an ephemeral port.
type Bind struct {
	Redis, FTP, MySQL, SMTP string
}

func Listen(runtime *sensor.Runtime) (*Server, error) {
	cfg := runtime.Config
	bind := Bind{}
	host := "0.0.0.0"
	if cfg.RedisPort != 0 {
		bind.Redis = net.JoinHostPort(host, strconv.Itoa(cfg.RedisPort))
	}
	if cfg.FTPPort != 0 {
		bind.FTP = net.JoinHostPort(host, strconv.Itoa(cfg.FTPPort))
	}
	if cfg.MySQLPort != 0 {
		bind.MySQL = net.JoinHostPort(host, strconv.Itoa(cfg.MySQLPort))
	}
	if cfg.SMTPPort != 0 {
		bind.SMTP = net.JoinHostPort(host, strconv.Itoa(cfg.SMTPPort))
	}
	return Open(runtime, bind)
}

func Open(runtime *sensor.Runtime, bind Bind) (*Server, error) {
	if runtime == nil {
		return nil, errors.New("lure runtime is required")
	}
	server := &Server{Runtime: runtime, now: time.Now, inflight: make(chan struct{}, maxConn)}
	for _, item := range []struct {
		kind, address string
	}{
		{"redis", bind.Redis},
		{"ftp", bind.FTP},
		{"mysql", bind.MySQL},
		{"smtp", bind.SMTP},
	} {
		if item.address == "" {
			continue
		}
		listener, err := net.Listen("tcp", item.address)
		if err != nil {
			_ = server.Close()
			return nil, err
		}
		server.bound = append(server.bound, bound{kind: item.kind, listener: listener})
	}
	return server, nil
}

func (value *Server) Addr(kind string) string {
	value.mu.Lock()
	defer value.mu.Unlock()
	for _, item := range value.bound {
		if item.kind == kind {
			return item.listener.Addr().String()
		}
	}
	return ""
}

func (value *Server) Close() error {
	var err error
	value.closeOnce.Do(func() {
		value.mu.Lock()
		defer value.mu.Unlock()
		for _, item := range value.bound {
			if closeErr := item.listener.Close(); closeErr != nil && err == nil {
				err = closeErr
			}
		}
	})
	return err
}

func (value *Server) Serve(ctx context.Context) error {
	if len(value.bound) == 0 {
		<-ctx.Done()
		return nil
	}
	var wg sync.WaitGroup
	for _, item := range value.bound {
		wg.Add(1)
		go func(item bound) {
			defer wg.Done()
			for {
				conn, err := item.listener.Accept()
				if err != nil {
					return
				}
				go value.handle(ctx, item.kind, conn)
			}
		}(item)
	}
	<-ctx.Done()
	_ = value.Close()
	wg.Wait()
	return nil
}

func (value *Server) handle(ctx context.Context, kind string, conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(readDeadline))
	switch kind {
	case "ftp":
		writeString(conn, fmtBanner("220 %s FTP service ready.\r\n", hostname(value.Runtime)))
	case "smtp":
		writeString(conn, fmtBanner("220 %s ESMTP\r\n", hostname(value.Runtime)))
	case "mysql":
		_, _ = conn.Write(mysqlHandshake(hostname(value.Runtime)))
	}
	select {
	case value.inflight <- struct{}{}:
		defer func() { <-value.inflight }()
	default:
		value.Runtime.Increment("rejected")
		return
	}
	peer := peerAddr(conn)
	peerRef := privacy.Digest(value.Runtime.Config.PrivacyKey, peer, 24)
	if value.Runtime.Blocked(peer) || value.Runtime.BlockedRef(peerRef) {
		value.Runtime.BlockedCount.Add(1)
		return
	}
	if !value.Runtime.Limiter.Allow(peerRef) {
		value.Runtime.Increment("rejected")
		return
	}
	switch kind {
	case "redis":
		serveRedis(ctx, value, conn, peer)
	case "ftp":
		serveFTP(ctx, value, conn, peer)
	case "mysql":
		serveMySQL(ctx, value, conn, peer)
	case "smtp":
		serveSMTP(ctx, value, conn, peer)
	}
}

func (value *Server) record(ctx context.Context, peer, transport, user string, match scenario.Match, ok bool) {
	signals := []model.Signal{}
	authKind := "unmatched"
	if ok {
		signals = append(signals, model.SignalPlantedCredential)
		authKind = "planted"
	}
	sessionKey := privacy.Digest(value.Runtime.Config.PrivacyKey,
		transport+":"+peer+":"+strconv.FormatInt(value.now().Unix()/1800, 10), 64)
	observation := value.Runtime.Observation(peer, sessionKey, transport, "login", signals, "OTHER", "")
	observation.Respond = false
	if ok {
		observation.CredentialID, observation.PlacementID = match.ID, match.PlacementID
		observation.CorrelationKey = value.Runtime.CorrelationRef(match.ID)
		observation.KeyScheme = value.Runtime.CorrelationScheme()
	}
	raw := transport + " login user=" + safeToken(user) + " auth=" + authKind
	if ok {
		raw += " credential=" + match.ID + " placement=" + match.PlacementID
	}
	if err := value.Runtime.Record(ctx, peer, observation, transport+" login", raw, nil); err != nil {
		value.Runtime.Increment("errors")
		return
	}
	value.Runtime.Increment("commands")
}

func peerAddr(conn net.Conn) string {
	host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil || host == "" {
		return "0.0.0.0"
	}
	return host
}

func hostname(runtime *sensor.Runtime) string {
	if runtime != nil && runtime.Persona.Hostname != "" {
		return runtime.Persona.Hostname
	}
	return "localhost"
}

func safeToken(value string) string {
	value = strings.ToValidUTF8(value, "\uFFFD")
	if len(value) > 64 {
		value = value[:64]
	}
	for len(value) > 0 {
		r, size := utf8.DecodeLastRuneInString(value)
		if r != utf8.RuneError || size > 1 {
			break
		}
		value = value[:len(value)-size]
	}
	return strings.ReplaceAll(strings.ReplaceAll(value, "\n", " "), "\r", " ")
}

func writeString(w io.Writer, value string) {
	_, _ = io.WriteString(w, value)
}

func readLine(reader *bufio.Reader) (string, error) {
	line, err := reader.ReadString('\n')
	if err != nil {
		return "", err
	}
	if len(line) > maxLine {
		return "", errors.New("line too long")
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func matchPresented(server *Server, presented string) (scenario.Match, bool) {
	return scenario.MatchToken(server.Runtime.Credentials, []byte(presented), server.now().UTC())
}

func fmtBanner(format string, args ...any) string {
	return fmt.Sprintf(format, args...)
}
