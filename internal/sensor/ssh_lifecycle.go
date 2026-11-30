package sensor

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/Coff0xc/agentharbor/internal/canonical"
	"github.com/Coff0xc/agentharbor/internal/evidence"
	"github.com/Coff0xc/agentharbor/internal/model"
)

// QueueSSHLifecycle only persists locally. Network delivery remains in the durable outbox loop.
func (value *Runtime) QueueSSHLifecycle(ctx context.Context, peer, sessionKey string, metadata model.SSHLifecycle) error {
	if !value.Config.SSHLifecycle {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	observation := value.Observation(peer, sessionKey, "ssh", "ssh_connection", nil, "SSH", "")
	observation.Lifecycle = &metadata
	raw, err := canonical.Marshal(metadata)
	if err == nil {
		observation.Evidence, err = evidence.Capture(value.Config.EvidenceKey, peer, "ssh", "SSH connection "+metadata.Stage,
			string(raw), observation.EventID, observation.SensorID, nil)
	}
	if err == nil && observation.Evidence == "" {
		err = errors.New("SSH lifecycle evidence key is required")
	}
	if err == nil {
		err = value.Outbox.Put(ctx, observation)
	}
	if err != nil {
		value.LifecycleCaptureFailures.Add(1)
		value.Increment("errors")
		slog.Error("ssh_lifecycle_capture_failed", "component", "terminal", "stage", metadata.Stage, "error_class", safeError(err))
	}
	return err
}
