package terminal

import (
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/scenario"
)

func TestMatchPlantedPassword(t *testing.T) {
	key := "sk-ah-" + strings.Repeat("ab", 32)
	creds := []scenario.Credential{{
		ID: "cred-1", PlacementID: "place-ssh", TokenSHA256: scenario.TokenHash(key),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}}
	match := matchPlantedPassword(creds, []byte(key), time.Now().UTC())
	if match.Kind != authPlanted || match.CredentialID != "cred-1" || match.PlacementID != "place-ssh" {
		t.Fatalf("planted match=%+v", match)
	}
	unmatched := matchPlantedPassword(creds, []byte("not-the-planted-key"), time.Now().UTC())
	if unmatched.Kind != authUnmatched || unmatched.CredentialID != "" {
		t.Fatalf("unmatched=%+v", unmatched)
	}
	expired := matchPlantedPassword(creds, []byte(key), time.Now().UTC().Add(2*time.Hour))
	if expired.Kind != authUnmatched {
		t.Fatalf("expired still planted: %+v", expired)
	}
}
