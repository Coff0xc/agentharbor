package terminal

import (
	"time"

	"github.com/Coff0xc/agentharbor/internal/scenario"
)

const (
	authPlanted   = "planted"
	authUnmatched = "unmatched"
)

type plantedMatch struct {
	Kind         string
	CredentialID string
	PlacementID  string
}

func loginAuthKind(value string) string {
	if value == authPlanted {
		return authPlanted
	}
	return authUnmatched
}

func matchPlantedPassword(credentials []scenario.Credential, password []byte, now time.Time) plantedMatch {
	match, ok := scenario.MatchToken(credentials, password, now)
	if !ok {
		return plantedMatch{Kind: authUnmatched}
	}
	return plantedMatch{Kind: authPlanted, CredentialID: match.ID, PlacementID: match.PlacementID}
}
