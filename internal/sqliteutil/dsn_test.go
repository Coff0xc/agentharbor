package sqliteutil

import (
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

func TestPropertyPathSpecialCharactersStayOutOfQuery(t *testing.T) {
	t.Parallel()
	query := url.Values{"_pragma": {"busy_timeout(5000)", "journal_mode(WAL)"}, "_txlock": {"immediate"}}
	for _, name := range []string{
		"plain.db", "state %2F.db", "state # fragment.db", "state ?mode=memory.db",
		"state &_pragma=off.db", "state 中文.db", "foo.db?bar",
	} {
		path := filepath.Join(t.TempDir(), name)
		dsn, err := DSN(path, query)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := url.Parse(dsn)
		if err != nil {
			t.Fatal(err)
		}
		if parsed.Scheme != "file" {
			t.Fatalf("scheme=%q dsn=%s", parsed.Scheme, dsn)
		}
		if parsed.Query().Get("_txlock") != "immediate" {
			t.Fatalf("options lost: %s", dsn)
		}
		if strings.Contains(parsed.RawQuery, "mode=memory") || parsed.Query().Get("mode") != "" {
			t.Fatalf("path leaked into query: %s", dsn)
		}
		if parsed.Fragment != "" {
			t.Fatalf("path fragment was interpreted: %s", dsn)
		}
	}
}
