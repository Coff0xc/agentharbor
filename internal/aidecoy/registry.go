package aidecoy

import (
	"sort"
	"sync"
	"time"

	"github.com/Coff0xc/agentharbor/internal/scenario"
)

// Registry contains hashes of random synthetic keys, never plaintext keys.
// Revoke changes memory immediately. Its caller must durably save Snapshot()
// before acknowledging administrative revocation across a process restart.
type Registry struct {
	mu     sync.RWMutex
	spec   scenario.Spec
	byHash map[string]scenario.Credential
	byID   map[string]string
}

func NewRegistry(spec scenario.Spec, credentials []scenario.Credential) (*Registry, error) {
	if err := (scenario.GatewayConfig{Spec: spec, Credentials: credentials}).Validate(); err != nil {
		return nil, err
	}
	r := &Registry{spec: spec.Clone(), byHash: map[string]scenario.Credential{}, byID: map[string]string{}}
	for _, c := range credentials {
		r.byHash[c.TokenSHA256] = cloneCredential(c)
		r.byID[c.ID] = c.TokenSHA256
	}
	return r, nil
}

func (r *Registry) Authenticate(key string, now time.Time) (scenario.Credential, bool) {
	// Bounds and a fixed issued-key syntax prevent retaining arbitrary secrets.
	if !scenario.ValidSyntheticKey(key) {
		return scenario.Credential{}, false
	}
	hash := scenario.TokenHash(key)
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, exists := r.byHash[hash]
	if !exists || c.RevokedAt != nil || !now.Before(c.ExpiresAt) {
		return scenario.Credential{}, false
	}
	return cloneCredential(c), true
}

func (r *Registry) Revoke(id string, at time.Time) bool {
	if at.IsZero() {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	hash, exists := r.byID[id]
	if !exists {
		return false
	}
	c := r.byHash[hash]
	if c.RevokedAt == nil {
		stamp := at.UTC()
		c.RevokedAt = &stamp
		r.byHash[hash] = c
	}
	return true
}

func (r *Registry) Snapshot() []scenario.Credential {
	r.mu.RLock()
	defer r.mu.RUnlock()
	result := make([]scenario.Credential, 0, len(r.byHash))
	for _, c := range r.byHash {
		result = append(result, cloneCredential(c))
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result
}

// Status describes the registry actually used for authentication. It contains
// no keys or hashes and includes in-memory revocations.
func (r *Registry) Status(now time.Time) scenario.CredentialStatus {
	status := (scenario.GatewayConfig{Spec: r.spec, Credentials: r.Snapshot()}).Status(now)
	status.Source = "running_registry"
	return status
}

func cloneCredential(c scenario.Credential) scenario.Credential {
	if c.RevokedAt != nil {
		t := *c.RevokedAt
		c.RevokedAt = &t
	}
	return c
}
