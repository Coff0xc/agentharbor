// Package backup contains safe restore operations for the control database.
package backup

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/Coff0xc/agentharbor/internal/sqliteutil"
	"github.com/Coff0xc/agentharbor/internal/store"

	_ "modernc.org/sqlite"
)

const maxBackupBytes = 8 << 30

// Restore validates a SQLite backup and atomically installs it into an empty
// state directory. The audit chain must verify with the supplied production
// key before the staged database can replace the destination.
func Restore(ctx context.Context, source, stateDir, auditKey string) (string, error) {
	if strings.TrimSpace(source) == "" || strings.TrimSpace(stateDir) == "" || auditKey == "" {
		return "", errors.New("source, state directory, and audit key are required")
	}
	sourcePath, err := filepath.Abs(source)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(sourcePath)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxBackupBytes {
		return "", errors.New("backup must be a regular non-empty database under 8 GiB")
	}
	if err := prepareDestination(stateDir); err != nil {
		return "", err
	}
	target := filepath.Join(stateDir, "control.db")
	if filepath.Clean(sourcePath) == filepath.Clean(target) {
		return "", errors.New("source and restored database must differ")
	}

	query := url.Values{}
	query.Set("mode", "ro")
	query.Add("_pragma", "busy_timeout(5000)")
	dsn, err := sqliteutil.DSN(sourcePath, query)
	if err != nil {
		return "", err
	}
	incoming, err := sql.Open("sqlite", dsn)
	if err != nil {
		return "", err
	}
	incoming.SetMaxOpenConns(1)
	defer incoming.Close()
	if err := incoming.PingContext(ctx); err != nil {
		return "", fmt.Errorf("open backup: %w", err)
	}
	var integrity string
	if err := incoming.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&integrity); err != nil {
		return "", err
	}
	if integrity != "ok" {
		return "", errors.New("backup integrity check failed")
	}
	var version int
	if err := incoming.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return "", err
	}
	if version < 1 || version > store.SchemaVersion {
		return "", errors.New("backup schema is not supported by this release")
	}

	temporary, err := os.CreateTemp(stateDir, ".restore-*.db")
	if err != nil {
		return "", err
	}
	temporaryPath := temporary.Name()
	if err := temporary.Close(); err != nil {
		os.Remove(temporaryPath)
		return "", err
	}
	if err := os.Remove(temporaryPath); err != nil {
		return "", err
	}
	defer os.Remove(temporaryPath)
	escaped := strings.ReplaceAll(filepath.ToSlash(temporaryPath), "'", "''")
	if _, err := incoming.ExecContext(ctx, "VACUUM INTO '"+escaped+"'"); err != nil {
		return "", fmt.Errorf("stage backup: %w", err)
	}
	if err := os.Chmod(temporaryPath, 0o600); err != nil {
		return "", err
	}
	staged, err := store.Open(ctx, temporaryPath, auditKey)
	if err != nil {
		return "", fmt.Errorf("validate restored database: %w", err)
	}
	valid, verifyErr := staged.VerifyAudit(ctx)
	closeErr := staged.Close()
	if verifyErr != nil {
		return "", verifyErr
	}
	if closeErr != nil {
		return "", closeErr
	}
	if !valid {
		return "", errors.New("restored audit chain does not verify")
	}
	if err := os.Rename(temporaryPath, target); err != nil {
		return "", err
	}
	if err := syncDirectory(stateDir); err != nil {
		return "", err
	}
	return target, nil
}

func prepareDestination(stateDir string) error {
	info, err := os.Stat(stateDir)
	if errors.Is(err, os.ErrNotExist) {
		return os.MkdirAll(stateDir, 0o700)
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("restore destination must be a directory")
	}
	entries, err := os.ReadDir(stateDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() != ".keep" {
			return errors.New("restore destination must be empty")
		}
	}
	return nil
}

func syncDirectory(path string) error {
	if runtime.GOOS == "windows" {
		// Windows does not expose POSIX directory fsync. The staged database
		// remains durable through SQLite's file sync and atomic rename.
		return nil
	}
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	if err := directory.Sync(); err != nil && !errors.Is(err, io.ErrClosedPipe) {
		// Some supported filesystems reject directory fsync. The database file
		// itself has already been synced by SQLite; retain the atomic rename.
		if strings.Contains(strings.ToLower(err.Error()), "invalid argument") {
			return nil
		}
		return err
	}
	return nil
}
