package scenario

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
)

// GatewayConfig is safe to give to the API gateway. It contains only hashes
// of generated keys; discovery artifacts belong on the selected decoy roles.
type GatewayConfig struct {
	Spec        Spec         `json:"spec"`
	Credentials []Credential `json:"credentials"`
}

func (b Bundle) Gateway() GatewayConfig {
	result := GatewayConfig{Spec: b.Spec.Clone(), Credentials: make([]Credential, len(b.Credentials))}
	for i, c := range b.Credentials {
		result.Credentials[i] = copyCredential(c)
	}
	return result
}

func copyCredential(c Credential) Credential {
	if c.RevokedAt != nil {
		stamp := *c.RevokedAt
		c.RevokedAt = &stamp
	}
	return c
}

func (g GatewayConfig) Validate() error {
	if err := g.Spec.Validate(); err != nil {
		return err
	}
	if len(g.Credentials) < 1 || len(g.Credentials) > 256 {
		return errors.New("invalid credential count")
	}
	placements := map[string]Placement{}
	for _, p := range g.Spec.Placements {
		placements[p.ID] = p
	}
	ids, hashes, covered := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, c := range g.Credentials {
		p, exists := placements[c.PlacementID]
		if !exists || !ValidID(c.ID) || !ValidTokenHash(c.TokenSHA256) || c.ScenarioID != g.Spec.ID || c.ScenarioRevision != g.Spec.Revision || c.ExpiresAt.IsZero() || c.ExpiresAt.After(p.ExpiresAt) {
			return errors.New("credential does not match scenario")
		}
		if ids[c.ID] || hashes[c.TokenSHA256] {
			return errors.New("duplicate credential identity")
		}
		if c.RevokedAt != nil && c.RevokedAt.IsZero() {
			return errors.New("invalid revocation time")
		}
		ids[c.ID], hashes[c.TokenSHA256], covered[c.PlacementID] = true, true, true
	}
	if len(covered) != len(placements) {
		return errors.New("placement has no credential")
	}
	return nil
}

func (b Bundle) Validate() error {
	if err := b.Gateway().Validate(); err != nil {
		return err
	}
	if b.CreatedAt.IsZero() || len(b.Artifacts) != len(b.Spec.Placements) || len(b.Credentials) != len(b.Artifacts) {
		return errors.New("invalid bundle creation time or artifact count")
	}
	placements := map[string]Placement{}
	for _, p := range b.Spec.Placements {
		placements[p.ID] = p
	}
	credentials := map[string]Credential{}
	for _, c := range b.Credentials {
		credentials[c.ID] = c
	}
	seenPlacement, seenCredential := map[string]bool{}, map[string]bool{}
	for _, a := range b.Artifacts {
		p, exists := placements[a.PlacementID]
		c, found := credentials[a.CredentialID]
		if !exists || !found || seenPlacement[p.ID] || seenCredential[c.ID] || c.PlacementID != p.ID || a.Path != p.Path || a.MediaType != "text/plain" || len(a.Content) > 8192 || !c.ExpiresAt.After(b.CreatedAt) {
			return errors.New("artifact does not match its placement")
		}
		key := ""
		for line := range strings.SplitSeq(a.Content, "\n") {
			if strings.HasPrefix(line, "OPENAI_API_KEY=") {
				if key != "" {
					return errors.New("duplicate artifact credential")
				}
				key = strings.TrimPrefix(line, "OPENAI_API_KEY=")
			}
		}
		if !ValidSyntheticKey(key) || TokenHash(key) != c.TokenSHA256 || a.Content != renderConfig(b.Spec, p, key) {
			return errors.New("artifact credential or scenario content mismatch")
		}
		seenPlacement[p.ID], seenCredential[c.ID] = true, true
	}
	return nil
}

const syntheticKeyPrefix = "sk-sahara-"

func ValidSyntheticKey(key string) bool {
	return len(key) == len(syntheticKeyPrefix)+64 &&
		strings.HasPrefix(key, syntheticKeyPrefix) &&
		ValidTokenHash(key[len(syntheticKeyPrefix):])
}

func LoadGateway(path string) (*GatewayConfig, error) {
	var config GatewayConfig
	if err := loadFile(path, 256<<10, &config); err != nil {
		return nil, err
	}
	if err := config.Validate(); err != nil {
		return nil, err
	}
	return &config, nil
}

func LoadBundle(path string) (*Bundle, error) {
	var bundle Bundle
	if err := loadFile(path, 1<<20, &bundle); err != nil {
		return nil, err
	}
	if err := bundle.Validate(); err != nil {
		return nil, err
	}
	return &bundle, nil
}

func loadFile(path string, limit int64, target any) error {
	f, err := os.Open(path)
	if err != nil {
		return errors.New("cannot open scenario configuration")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return errors.New("scenario configuration must be a bounded regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return errors.New("scenario configuration exceeds read limit")
	}
	if err := CheckJSON(data); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(target); err != nil {
		return errors.New("invalid scenario configuration JSON")
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return errors.New("trailing scenario configuration JSON")
	}
	return nil
}
