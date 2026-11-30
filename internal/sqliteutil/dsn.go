// Package sqliteutil constructs SQLite URIs without interpreting filesystem
// characters as connection options.
package sqliteutil

import (
	"net/url"
	"path/filepath"
	"runtime"
	"strings"
)

// DSN resolves path to an absolute file URI and adds the caller's options.
// Percent escapes, query delimiters and fragments in path remain literal.
func DSN(path string, query url.Values) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	uriPath := filepath.ToSlash(abs)
	if runtime.GOOS == "windows" && !strings.HasPrefix(uriPath, "/") {
		uriPath = "/" + uriPath
	}
	u := url.URL{Scheme: "file", Path: uriPath, RawQuery: query.Encode()}
	return u.String(), nil
}
