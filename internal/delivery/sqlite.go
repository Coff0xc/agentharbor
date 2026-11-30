package delivery

import (
	"net/url"

	"github.com/Coff0xc/agentharbor/internal/sqliteutil"
)

// outboxDSN keeps filesystem names separate from SQLite URI options. In
// particular, percent escapes and fragments in a state directory are literal.
func outboxDSN(path string) (string, error) {
	return sqliteutil.DSN(path, url.Values{
		"_pragma": {"busy_timeout(5000)", "journal_mode(WAL)", "synchronous(FULL)"},
		"_txlock": {"immediate"},
	})
}
