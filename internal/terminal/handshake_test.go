package terminal

import (
	"bufio"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestMalformedSSHIdentIsRejected(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	errCh := make(chan error, 1)
	go func() {
		_, err := acceptSSHIdent(server, time.Now().Add(2*time.Second))
		errCh <- err
	}()
	banner, err := bufio.NewReader(client).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(banner, "SSH-2.0-OpenSSH_9.2p1") {
		t.Fatalf("missing server banner: %q", banner)
	}
	if _, err := client.Write([]byte("SSH-1111-OpenSSH_9.0\r\n")); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 64)
	n, err := client.Read(reply)
	if err != nil && err != io.EOF {
		t.Fatal(err)
	}
	if !strings.Contains(string(reply[:n]), "Invalid SSH identification string") {
		t.Fatalf("reply=%q", reply[:n])
	}
	if err := <-errCh; err == nil {
		t.Fatal("malformed ident was accepted")
	}
}

func TestValidSSHIdentIsAccepted(t *testing.T) {
	server, client := net.Pipe()
	defer client.Close()
	ident := []byte("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n")
	errCh := make(chan error, 1)
	go func() {
		conn, err := acceptSSHIdent(server, time.Now().Add(2*time.Second))
		if err != nil {
			errCh <- err
			return
		}
		buf := make([]byte, len(ident))
		_, err = io.ReadFull(conn, buf)
		if err != nil {
			errCh <- err
			return
		}
		if string(buf) != string(ident) {
			errCh <- err
			return
		}
		_ = conn.Close()
		errCh <- nil
	}()
	if _, err := bufio.NewReader(client).ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write(ident); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
}
