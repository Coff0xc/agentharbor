package privacy

import (
	"strings"
	"testing"

	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/persona"
)

func TestPropertyDigestIsDeterministicAndExactLength(t *testing.T) {
	t.Parallel()
	for _, length := range []int{0, 1, 24, 32, 64} {
		first := Digest("key", "value", length)
		if len(first) != length {
			t.Fatalf("length=%d got %d", length, len(first))
		}
		if Digest("key", "value", length) != first {
			t.Fatal("digest is not deterministic")
		}
		if Digest("other", "value", length) == first && length > 0 {
			t.Fatal("digest ignored the key")
		}
	}
}

func TestCounterexampleDigestPanicsOutsideHMACHexLength(t *testing.T) {
	t.Parallel()
	for _, length := range []int{-1, 65, 128} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatalf("Digest(%d) did not panic", length)
				}
			}()
			_ = Digest("key", "value", length)
		}()
	}
}

func TestCounterexampleRedactionSignalsDoNotCatchSecretKeySuffixes(t *testing.T) {
	t.Parallel()
	scene := persona.FromSeed(strings.Repeat("a", 64), 2222, 8080)
	_, signals, _ := HTTPIntent("/login", "secret_key="+"aabbccdd", "", "sqlmap", scene)
	joined := strings.Join(signalStrings(signals), ",")
	if !containsSignal(signals, model.SignalSensitivePath) || !containsSignal(signals, model.SignalScanner) {
		t.Fatalf("expected login/scanner signals, got %s", joined)
	}
}

func TestPropertyHTTPIntentIsStableForSameInputs(t *testing.T) {
	t.Parallel()
	scene := persona.FromSeed(strings.Repeat("ab", 32), 2222, 8080)
	target, signals, canary := HTTPIntent(scene.SupportPath, "", "union select 1", "nuclei", scene)
	if target != "debug" || canary != "" || !containsSignal(signals, model.SignalSQLProbe) {
		t.Fatalf("support path: target=%s canary=%s signals=%v", target, canary, signals)
	}
	again, againSignals, againCanary := HTTPIntent(scene.SupportPath, "", "union select 1", "nuclei", scene)
	if again != target || againCanary != canary || len(againSignals) != len(signals) {
		t.Fatal("HTTPIntent is not deterministic")
	}
}

func containsSignal(values []model.Signal, want model.Signal) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func signalStrings(values []model.Signal) []string {
	out := make([]string, len(values))
	for i, value := range values {
		out[i] = string(value)
	}
	return out
}
