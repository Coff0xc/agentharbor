package evidence

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestPropertyRedactRemovesCapturedSecretsAndKeepsUTF8(t *testing.T) {
	t.Parallel()
	needle := "aabbccdd"
	urlUser, urlPass := "alice", "qwerty"
	cases := []struct{ in, hidden string }{
		{"password=" + needle, needle},
		{"API_KEY: " + needle, needle},
		{"token = " + needle, needle},
		{"https://" + urlUser + ":" + urlPass + "@example.test/x", urlUser + ":" + urlPass},
	}
	for _, item := range cases {
		got := Redact(item.in)
		if strings.Contains(got, item.hidden) {
			t.Fatalf("secret %q survived in %q", item.hidden, got)
		}
		if !utf8.ValidString(got) {
			t.Fatalf("redaction produced invalid UTF-8: %q", got)
		}
	}
}

func TestPropertyClipNeverSplitsARune(t *testing.T) {
	t.Parallel()
	value := strings.Repeat("é", 100) + strings.Repeat("😀", 50)
	for limit := 0; limit <= 40; limit++ {
		got := clip(value, limit)
		if !utf8.ValidString(got) || len(got) > limit {
			t.Fatalf("limit=%d got len=%d valid=%v", limit, len(got), utf8.ValidString(got))
		}
	}
}

func TestCounterexampleRedactLeavesSuffixSecretsAndBearerTokens(t *testing.T) {
	t.Parallel()
	// The production regex requires the keyword to sit immediately before : or =.
	// These forms are used in the wild and currently survive.
	visible := "still-visible"
	for _, item := range []string{
		"secret_key=" + visible,
		"token_id=" + visible,
		"password1=" + visible,
		"Authorization: Bearer " + visible,
	} {
		if !strings.Contains(Redact(item), visible) {
			t.Fatalf("counterexample disappeared; redact is stricter than documented: %q -> %q", item, Redact(item))
		}
	}
}
