package terminal

import (
	"bufio"
	"bytes"
	"errors"
	"net"
	"regexp"
	"time"
)

const (
	sshIdentLimit        = 255
	sshInvalidIdentReply = "Invalid SSH identification string.\r\n"
)

var sshClientIdentPattern = regexp.MustCompile(`^SSH-(2\.0|1\.99)-[[:graph:]]+(?: [[:print:]]*)?\r?\n$`)

type handshakeConn struct {
	net.Conn
	prefix     []byte
	dropBanner bool
}

func (c *handshakeConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

func (c *handshakeConn) Write(p []byte) (int, error) {
	if c.dropBanner && bytes.HasPrefix(p, []byte("SSH-")) && bytes.Contains(p, []byte("\n")) && len(p) <= sshIdentLimit+2 {
		c.dropBanner = false
		return len(p), nil
	}
	c.dropBanner = false
	return c.Conn.Write(p)
}

func acceptSSHIdent(conn net.Conn, deadline time.Time) (net.Conn, error) {
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	if _, err := conn.Write([]byte(sshServerVersion + "\r\n")); err != nil {
		return nil, err
	}
	reader := bufio.NewReaderSize(conn, 512)
	ident := make([]byte, 0, 64)
	for {
		b, err := reader.ReadByte()
		if err != nil {
			return nil, err
		}
		ident = append(ident, b)
		if len(ident) > sshIdentLimit {
			_, _ = conn.Write([]byte(sshInvalidIdentReply))
			_ = conn.Close()
			return nil, errors.New("SSH identification string too long")
		}
		if b == '\n' {
			break
		}
	}
	if !sshClientIdentPattern.Match(ident) {
		_, _ = conn.Write([]byte(sshInvalidIdentReply))
		_ = conn.Close()
		return nil, errors.New("invalid SSH identification string")
	}
	prefix := ident
	if n := reader.Buffered(); n > 0 {
		extra := make([]byte, n)
		_, _ = reader.Read(extra)
		prefix = append(append([]byte{}, ident...), extra...)
	}
	return &handshakeConn{Conn: conn, prefix: prefix, dropBanner: true}, nil
}
