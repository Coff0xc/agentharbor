package scenario

import "time"

// CredentialStatus describes the loaded configuration, not deployment or
// reachability. It deliberately excludes both plaintext keys and token hashes.
type CredentialStatus struct {
	EvaluatedAt  time.Time         `json:"evaluated_at"`
	Source       string            `json:"source"`
	Total        int               `json:"total"`
	Active       int               `json:"active"`
	Expired      int               `json:"expired"`
	Revoked      int               `json:"revoked"`
	ExpiringSoon int               `json:"expiring_soon"`
	Uncovered    int               `json:"uncovered_placements"`
	NextExpiry   *time.Time        `json:"next_expiry,omitempty"`
	Placements   []PlacementStatus `json:"placements"`
}

type PlacementStatus struct {
	ID           string     `json:"placement_id"`
	Active       int        `json:"active"`
	Expired      int        `json:"expired"`
	Revoked      int        `json:"revoked"`
	ExpiringSoon int        `json:"expiring_soon"`
	NextExpiry   *time.Time `json:"next_expiry,omitempty"`
}

// Status is evaluated with the same expiry/revocation rules as gateway auth.
// Call on a validated GatewayConfig; the seven-day threshold is advisory.
func (g GatewayConfig) Status(now time.Time) CredentialStatus {
	now = now.UTC()
	result := CredentialStatus{EvaluatedAt: now, Source: "configuration", Total: len(g.Credentials), Placements: make([]PlacementStatus, len(g.Spec.Placements))}
	byPlacement := make(map[string]int, len(g.Spec.Placements))
	for i, p := range g.Spec.Placements {
		result.Placements[i].ID = p.ID
		byPlacement[p.ID] = i
	}
	for _, c := range g.Credentials {
		p := &result.Placements[byPlacement[c.PlacementID]]
		switch {
		case c.RevokedAt != nil:
			result.Revoked++
			p.Revoked++
		case !now.Before(c.ExpiresAt):
			result.Expired++
			p.Expired++
		default:
			result.Active++
			p.Active++
			if !c.ExpiresAt.After(now.Add(7 * 24 * time.Hour)) {
				result.ExpiringSoon++
				p.ExpiringSoon++
			}
			if result.NextExpiry == nil || c.ExpiresAt.Before(*result.NextExpiry) {
				stamp := c.ExpiresAt.UTC()
				result.NextExpiry = &stamp
			}
			if p.NextExpiry == nil || c.ExpiresAt.Before(*p.NextExpiry) {
				stamp := c.ExpiresAt.UTC()
				p.NextExpiry = &stamp
			}
		}
	}
	for _, p := range result.Placements {
		if p.Active == 0 {
			result.Uncovered++
		}
	}
	return result
}
