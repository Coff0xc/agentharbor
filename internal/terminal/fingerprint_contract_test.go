package terminal

import (
	"strings"
	"testing"
)

func TestOpenSSH92AlgorithmContract(t *testing.T) {
	server := &Server{}
	state := &connectionState{server: server}
	config := server.sshConfig(state)
	if !strings.HasPrefix(config.ServerVersion, "SSH-2.0-OpenSSH_9.2p1") {
		t.Fatalf("banner=%q", config.ServerVersion)
	}
	joined := strings.Join(config.KeyExchanges, ",")
	if strings.Contains(joined, "mlkem") {
		t.Fatalf("post-9.2 KEX advertised: %s", joined)
	}
	for _, name := range []string{"curve25519-sha256", "diffie-hellman-group14-sha256"} {
		if !contains(config.KeyExchanges, name) {
			t.Fatalf("missing 9.2 KEX %s", name)
		}
	}
	if !contains(config.Ciphers, "aes128-ctr") {
		t.Fatalf("missing ctr cipher: %v", config.Ciphers)
	}
	if contains(config.MACs, "hmac-sha1") {
		t.Fatalf("weak MAC advertised: %v", config.MACs)
	}
}
