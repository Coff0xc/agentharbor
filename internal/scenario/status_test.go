package scenario

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestStatusUsesAuthBoundariesAndCountsPerPlacement(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	spec := testSpec()
	for i := range spec.Placements {
		spec.Placements[i].ExpiresAt = now.Add(30 * 24 * time.Hour)
	}
	b, err := Generate(spec, now)
	if err != nil {
		t.Fatal(err)
	}
	g := b.Gateway()
	// Exact expiry is unusable; a revocation is immediate even when its
	// timestamp is in the future, matching Registry.Authenticate.
	g.Credentials[0].ExpiresAt = now
	revoked := now.Add(time.Hour)
	g.Credentials[1].RevokedAt = &revoked
	status := g.Status(now)
	if status.Active != 0 || status.Expired != 1 || status.Revoked != 1 || status.Uncovered != 2 || status.NextExpiry != nil {
		t.Fatalf("bad inactive summary: %+v", status)
	}
	for i, duration := range []time.Duration{7 * 24 * time.Hour, 7*24*time.Hour + time.Second} {
		c := g.Credentials[i]
		c.ID += "-new"
		c.TokenSHA256 = strings.Repeat(string(rune('c'+i)), 64)
		c.ExpiresAt, c.RevokedAt = now.Add(duration), nil
		g.Credentials = append(g.Credentials, c)
	}
	if err := g.Validate(); err != nil {
		t.Fatal(err)
	}
	status = g.Status(now)
	if status.Total != 4 || status.Active != 2 || status.Expired != 1 || status.Revoked != 1 || status.ExpiringSoon != 1 || status.Uncovered != 0 || status.NextExpiry == nil || !status.NextExpiry.Equal(now.Add(7*24*time.Hour)) {
		t.Fatalf("bad rollover summary: %+v", status)
	}
	if status.Placements[0].Active != 1 || status.Placements[0].Expired != 1 || status.Placements[0].ExpiringSoon != 1 || status.Placements[1].Revoked != 1 {
		t.Fatal("per-placement state does not match aggregate")
	}
	raw, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range g.Credentials {
		if strings.Contains(string(raw), c.TokenSHA256) || strings.Contains(string(raw), c.ID) {
			t.Fatal("status disclosed credential material or identity")
		}
	}
}
