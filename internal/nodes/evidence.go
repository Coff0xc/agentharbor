package nodes

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/Coff0xc/agentharbor/internal/evidence"
	"github.com/Coff0xc/agentharbor/internal/fernet"
	"github.com/Coff0xc/agentharbor/internal/model"
)

// Keep a bounded decrypt path. No retired key is automatically evicted: it can
// still be needed by retained evidence or an offline node's pending outbox.
const MaxHistoricalEvidenceKeys = 8

var ErrEvidenceKeyCapacity = fmt.Errorf("evidence key history is full: %w", ErrCapacity)
var ErrInvalidEvidence = errors.New("invalid node evidence")

// EvidenceKeys returns the current key followed by retired keys, all belonging
// to one node. Revocation denies ingestion, not authorized historical reads.
// The single query takes a consistent snapshot across a concurrent rotation.
func (value *Registry) EvidenceKeys(ctx context.Context, nodeID string) ([]string, error) {
	rows, err := value.Store.DB.QueryContext(ctx, `SELECT evidence_key AS wrapped_key,0 AS priority,version AS generation
 FROM nodes WHERE id=? UNION ALL
 SELECT wrapped_key,1,retired_version FROM node_evidence_key_history WHERE node_id=?
 ORDER BY priority,generation DESC LIMIT ?`, nodeID, nodeID, MaxHistoricalEvidenceKeys+2)
	if err != nil {
		return nil, err
	}
	wrapped := []string{}
	for rows.Next() {
		var encrypted string
		var priority, generation int
		if err := rows.Scan(&encrypted, &priority, &generation); err != nil {
			rows.Close()
			return nil, err
		}
		if len(wrapped) == 0 && priority != 0 {
			rows.Close()
			return nil, errors.New("evidence key unavailable")
		}
		wrapped = append(wrapped, encrypted)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	if len(wrapped) == 0 || wrapped[0] == "" {
		return nil, errors.New("evidence key unavailable")
	}
	if len(wrapped) > MaxHistoricalEvidenceKeys+1 {
		return nil, ErrEvidenceKeyCapacity
	}
	return value.unwrapEvidenceKeys(wrapped)
}

func (value *Registry) unwrapEvidenceKeys(wrapped []string) ([]string, error) {
	vault, err := fernet.ParseKey(value.Wrapping)
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(wrapped))
	for _, encrypted := range wrapped {
		plaintext, err := vault.Decrypt(encrypted)
		if err != nil {
			return nil, errors.New("wrapped evidence key integrity failed")
		}
		if _, err := fernet.ParseKey(string(plaintext)); err != nil {
			return nil, errors.New("wrapped evidence key is invalid")
		}
		keys = append(keys, string(plaintext))
	}
	return keys, nil
}

// Validate the complete retained keyring in the same transaction as rotation.
// A legacy node without a current key can be rebound only if it has no history.
func (value *Registry) validateEvidenceKeyRotationTx(ctx context.Context, tx *sql.Tx, nodeID, current string) (int, error) {
	rows, err := tx.QueryContext(ctx, `SELECT wrapped_key FROM node_evidence_key_history
 WHERE node_id=? ORDER BY retired_version DESC LIMIT ?`, nodeID, MaxHistoricalEvidenceKeys+1)
	if err != nil {
		return 0, err
	}
	history := []string{}
	for rows.Next() {
		var wrapped string
		if err := rows.Scan(&wrapped); err != nil {
			rows.Close()
			return 0, err
		}
		history = append(history, wrapped)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return 0, err
	}
	if len(history) > MaxHistoricalEvidenceKeys {
		return 0, ErrEvidenceKeyCapacity
	}
	if current == "" {
		if len(history) != 0 {
			return 0, errors.New("evidence key unavailable")
		}
		return 0, nil
	}
	_, err = value.unwrapEvidenceKeys(append([]string{current}, history...))
	return len(history), err
}

func (value *Registry) OpenEvidence(ctx context.Context, nodeID, sealed string) (model.Evidence, error) {
	keys, err := value.EvidenceKeys(ctx, nodeID)
	if err != nil {
		return model.Evidence{}, err
	}
	for _, key := range keys {
		if err := ctx.Err(); err != nil {
			return model.Evidence{}, err
		}
		opened, err := evidence.Open(key, sealed)
		if err == nil {
			if !(Identity{ID: nodeID}).Owns(opened.SensorID, opened.Protocol) {
				return model.Evidence{}, ErrInvalidEvidence
			}
			return opened, nil
		}
	}
	return model.Evidence{}, ErrInvalidEvidence
}
