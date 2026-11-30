package decoyjournal

import (
	"context"
	"database/sql"
)

// Verify checks one consistent snapshot of every retained event, including
// SQLite integrity, evidence authentication, the payload hash, and the indexed
// event identity. It returns only the verified count, never decrypted evidence.
// An external checkpoint is still needed to detect deleted records, reordered
// sequence numbers, or rollback of an otherwise valid whole database.
func (j *Journal) Verify(ctx context.Context) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	tx, err := j.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return 0, storageError(ctx)
	}
	defer tx.Rollback()
	var integrity string
	if err := tx.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&integrity); err != nil {
		return 0, storageError(ctx)
	}
	if integrity != "ok" {
		return 0, ErrIntegrity
	}
	var version, capacity int
	var keyCheck string
	if err := tx.QueryRowContext(ctx, "SELECT version,capacity,key_check FROM journal_meta WHERE id=1").Scan(&version, &capacity, &keyCheck); err != nil {
		return 0, storageError(ctx)
	}
	if version != 1 || capacity < 1 || capacity > 10_000_000 {
		return 0, ErrIntegrity
	}
	plain, err := j.key.Decrypt(keyCheck)
	if err != nil || string(plain) != marker {
		return 0, ErrKeyMismatch
	}
	rows, err := tx.QueryContext(ctx, `SELECT event_id,scenario_id,scenario_revision,placement_id,credential_id,operation,occurred_at,content_sha256,sealed FROM journal_events ORDER BY seq`)
	if err != nil {
		return 0, storageError(ctx)
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		event, err := j.decode(rows)
		if err != nil {
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			return 0, err
		}
		if _, _, _, err := normalize(event); err != nil {
			return 0, ErrIntegrity
		}
		count++
		if count > capacity {
			return 0, ErrIntegrity
		}
	}
	if rows.Err() != nil {
		return 0, storageError(ctx)
	}
	if err := rows.Close(); err != nil {
		return 0, storageError(ctx)
	}
	if err := tx.Commit(); err != nil {
		return 0, storageError(ctx)
	}
	return count, nil
}
