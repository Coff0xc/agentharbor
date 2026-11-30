package persona

import (
	"strings"
	"testing"
)

func TestPropertyFromSeedIsDeterministicForValidSeeds(t *testing.T) {
	t.Parallel()
	seed := strings.Repeat("ab", 32)
	first := FromSeed(seed, 2222, 8080)
	second := FromSeed(seed, 2222, 8080)
	if first.Hostname != second.Hostname || first.AppKey != second.AppKey || first.SupportPath != second.SupportPath || first.Build != second.Build {
		t.Fatalf("persona changed: %+v vs %+v", first, second)
	}
	if first.Hostname == "" || first.AppKey == "" || first.SupportPath == "" {
		t.Fatalf("blank persona fields: %+v", first)
	}
	other := FromSeed(strings.Repeat("cd", 32), 2222, 8080)
	if other.Hostname == first.Hostname && other.AppKey == first.AppKey {
		t.Fatal("distinct seeds produced identical personas")
	}
}

func TestCounterexampleShortSeedPanics(t *testing.T) {
	t.Parallel()
	defer func() {
		if recover() == nil {
			t.Fatal("short seed did not panic")
		}
	}()
	_ = FromSeed("abc", 2222, 8080)
}

func TestCounterexampleHostnameDoesNotUniquelyIdentifySeed(t *testing.T) {
	t.Parallel()
	// Hostname uses service(seed[:2]) plus seed[2:6]. Seeds that share those
	// six hex characters collide even when the remaining 58 characters differ.
	left := FromSeed("aa0000"+strings.Repeat("1", 58), 2222, 8080)
	right := FromSeed("aa0000"+strings.Repeat("2", 58), 2222, 8080)
	if left.Hostname != right.Hostname {
		t.Fatalf("expected hostname collision, got %s vs %s", left.Hostname, right.Hostname)
	}
	if left.AppKey == right.AppKey {
		t.Fatal("app key ignored the remainder of the seed")
	}
}
