package model

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"github.com/Coff0xc/agentharbor/internal/canonical"

	"github.com/google/uuid"
)

// SSHLifecycle describes transport phases without credentials or source addresses.
type SSHLifecycle struct {
	ConnectionID      string `json:"connection_id"`
	Stage             string `json:"stage"`
	Reason            string `json:"reason"`
	DurationMS        int64  `json:"duration_ms"`
	AuthAttempts      int    `json:"auth_attempts"`
	Commands          int64  `json:"commands"`
	HandshakeComplete bool   `json:"handshake_complete"`
	Authenticated     bool   `json:"authenticated"`
	SessionMode       string `json:"session_mode,omitempty"`
}

func (value SSHLifecycle) Validate() error {
	id, err := uuid.Parse(value.ConnectionID)
	if err != nil || id == uuid.Nil || id.String() != value.ConnectionID || value.DurationMS < 0 ||
		value.AuthAttempts < 0 || value.AuthAttempts > 128 || value.Commands < 0 || value.Commands > 10000 ||
		(value.Authenticated && !value.HandshakeComplete) {
		return errors.New("invalid SSH lifecycle identity or counts")
	}
	switch value.Stage {
	case "connected":
		if value.Reason != "" || value.DurationMS != 0 || value.AuthAttempts != 0 || value.Commands != 0 || value.HandshakeComplete || value.Authenticated || value.SessionMode != "" {
			return errors.New("invalid initial SSH lifecycle")
		}
	case "authenticated":
		if value.Reason != "" || !value.Authenticated || value.Commands != 0 || value.SessionMode != "" {
			return errors.New("invalid authenticated SSH lifecycle")
		}
	case "closed":
		switch value.Reason {
		case "paused", "blocked", "capacity", "server_shutdown", "idle_timeout", "lifetime_timeout",
			"handshake_timeout", "handshake_failed", "authentication_failed", "authentication_incomplete",
			"client_closed", "transport_closed", "capture_failed":
		default:
			return errors.New("invalid SSH lifecycle close reason")
		}
		switch value.SessionMode {
		case "", "exec", "shell":
		default:
			return errors.New("invalid SSH session mode")
		}
	default:
		return errors.New("invalid SSH lifecycle stage")
	}
	return nil
}

// Fingerprint binds the visible phase to the encrypted evidence input hash.
func (value SSHLifecycle) Fingerprint() (string, error) {
	if err := value.Validate(); err != nil {
		return "", err
	}
	raw, err := canonical.Marshal(value)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:]), nil
}
