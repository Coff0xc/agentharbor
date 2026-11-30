package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/Coff0xc/agentharbor/internal/fernet"
	"github.com/Coff0xc/agentharbor/internal/model"

	"github.com/google/uuid"
)

func TestCaptureEncryptsRedactsAndPreservesRawHash(t *testing.T) {
	key, err := fernet.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	other, err := fernet.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	raw := "POST /login?password=synthetic-secret\xff"
	terminal := &model.TerminalCapture{
		ChannelID: strings.Repeat("a", 32), CWD: "/root", Stdin: "echo token=synthetic-secret",
		Stdout: "service token=synthetic-secret\n", Stderr: "", ExitStatus: 0,
	}
	sealed, err := Capture(key, "192.0.2.10", "ssh", "echo token=synthetic-secret", raw,
		uuid.New(), "edge-01-ssh", terminal)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sealed, "synthetic-secret") || len(sealed) > 14336 {
		t.Fatal("sealed evidence exposes plaintext or exceeds its envelope")
	}
	record, err := Open(key, sealed)
	if err != nil {
		t.Fatal(err)
	}
	if record.Version != 2 || !strings.Contains(record.Terminal.Stdin, "[redacted]") ||
		!strings.Contains(record.Terminal.Stdout, "[redacted]") || !strings.Contains(record.Summary, "[redacted]") {
		t.Fatalf("sensitive fields were not redacted: %+v", record)
	}
	sum := sha256.Sum256([]byte(raw))
	if record.InputSHA256 != hex.EncodeToString(sum[:]) {
		t.Fatal("raw bytes were normalized before hashing")
	}
	if _, err := Open(other, sealed); err == nil {
		t.Fatal("wrong key decrypted evidence")
	}
	tampered := []byte(sealed)
	tampered[len(tampered)-1] ^= 1
	if _, err := Open(key, string(tampered)); err == nil {
		t.Fatal("tampered evidence was accepted")
	}
}

func TestVersionOneEvidenceRemainsReadable(t *testing.T) {
	key, err := fernet.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := Capture(key, "203.0.113.9", "http", "GET /.env",
		"GET /.env\nUser-Agent: synthetic", uuid.New(), "edge-01-http", nil)
	if err != nil {
		t.Fatal(err)
	}
	record, err := Open(key, sealed)
	if err != nil {
		t.Fatal(err)
	}
	if record.Version != 1 || record.Terminal != nil || len(record.Indicators) != 0 {
		t.Fatalf("unexpected v1 evidence: %+v", record)
	}
}

func TestCaptureBoundsSerializedEscapesAndKeepsOriginalHash(t *testing.T) {
	key, err := fernet.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, withTerminal := range []bool{false, true} {
		var terminal *model.TerminalCapture
		protocol, sensor := "http", "edge-01-http"
		if withTerminal {
			protocol, sensor = "ssh", "edge-01-ssh"
			terminal = &model.TerminalCapture{CWD: "/root", Stdin: strings.Repeat("\x00", 1024),
				Stdout: strings.Repeat("<", 2048), Stderr: strings.Repeat("\x00", 2048)}
		}
		raw := strings.Repeat("\x00", 2048)
		id := uuid.New()
		sealed, err := Capture(key, "198.51.100.40", protocol, raw, raw, id, sensor, terminal)
		if err != nil || len(sealed) > 14336 {
			t.Fatalf("valid escaped content could not be captured: terminal=%v length=%d err=%v", withTerminal, len(sealed), err)
		}
		opened, err := Open(key, sealed)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(raw))
		if opened.EventID != id || opened.SensorID != sensor || opened.InputSHA256 != hex.EncodeToString(sum[:]) ||
			!strings.Contains(opened.Summary, "[capture text clipped]") {
			t.Fatalf("clipping changed evidence identity or omitted disposition: %+v", opened)
		}
		if withTerminal && (!opened.Terminal.OutputTruncated || opened.Terminal.InputRejected) {
			t.Fatalf("output clipping misreported input rejection: %+v", opened.Terminal)
		}
		if terminal != nil && len(terminal.Stdout) != 2048 {
			t.Fatal("capture changed caller's terminal record")
		}
	}
}
