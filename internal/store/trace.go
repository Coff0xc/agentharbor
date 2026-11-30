package store

import (
	"context"
	"database/sql"
	"errors"
)

// TraceEvent is one recorded observation in a credential chain.
type TraceEvent struct {
	EventID      string  `json:"event_id"`
	SessionID    string  `json:"session_id"`
	SensorID     string  `json:"sensor_id"`
	NodeID       string  `json:"node_id"`
	Transport    string  `json:"transport"`
	Target       string  `json:"target"`
	Method       string  `json:"method"`
	Signals      string  `json:"signals"`
	CredentialID string  `json:"credential_id"`
	PlacementID  string  `json:"placement_id"`
	KeyScheme    string  `json:"key_scheme"`
	SourceRef    string  `json:"source_ref"`
	Created      float64 `json:"created"`
}

// CredentialChain is the retrospective answer for one login event: which lure
// was used, where it was planted, and every later use of the same token.
type CredentialChain struct {
	RootEventID  string       `json:"root_event_id"`
	Correlation  string       `json:"correlation_key"`
	CredentialID string       `json:"credential_id"`
	PlacementID  string       `json:"placement_id"`
	Protocols    []string     `json:"protocols"`
	KeySchemes   []string     `json:"key_schemes"`
	FirstSeen    float64      `json:"first_seen"`
	LastSeen     float64      `json:"last_seen"`
	Events       []TraceEvent `json:"events"`
	Complete     bool         `json:"complete"`
	Warning      string       `json:"warning,omitempty"`
	// Boundaries are facts the store cannot prove, kept next to the chain so a
	// reader cannot mistake correlation for identity.
	Boundaries []string `json:"boundaries"`
}

var ErrTraceMissing = errors.New("event not found for credential trace")

// TraceByEvent walks one event to its session correlation key and returns every
// event sharing that key, ordered by observation time. An event without a
// correlation key yields a single-event chain and never borrows a peer's key.
func (value *Store) TraceByEvent(ctx context.Context, eventID string) (CredentialChain, error) {
	chain := CredentialChain{RootEventID: eventID, Events: []TraceEvent{}}
	var sessionID string
	err := value.DB.QueryRowContext(ctx, `SELECT s.id,COALESCE(s.correlation_key,'') FROM events e
      JOIN sessions s ON s.id=e.session_id WHERE e.id=?`, eventID).Scan(&sessionID, &chain.Correlation)
	if errors.Is(err, sql.ErrNoRows) {
		return chain, ErrTraceMissing
	}
	if err != nil {
		return chain, err
	}
	query := `SELECT e.id,e.session_id,s.sensor_id,COALESCE(e2.node_id,''),s.transport,e.target,e.method,e.signals,
      COALESCE(e.credential_id,''),COALESCE(e.placement_id,''),COALESCE(e2.source_ref,''),e.created,COALESCE(s.key_scheme,'')
      FROM events e JOIN sessions s ON s.id=e.session_id
      LEFT JOIN event_evidence e2 ON e2.event_id=e.id
      WHERE e.session_id=? ORDER BY e.created,e.id`
	arguments := []any{sessionID}
	if chain.Correlation != "" {
		query = `SELECT e.id,e.session_id,s.sensor_id,COALESCE(e2.node_id,''),s.transport,e.target,e.method,e.signals,
      COALESCE(e.credential_id,''),COALESCE(e.placement_id,''),COALESCE(e2.source_ref,''),e.created,COALESCE(s.key_scheme,'')
      FROM events e JOIN sessions s ON s.id=e.session_id
      LEFT JOIN event_evidence e2 ON e2.event_id=e.id
      WHERE s.correlation_key=? ORDER BY e.created,e.id`
		arguments = []any{chain.Correlation}
	}
	rows, err := value.DB.QueryContext(ctx, query, arguments...)
	if err != nil {
		return chain, err
	}
	defer rows.Close()
	seenProtocol := map[string]bool{}
	seenScheme := map[string]bool{}
	for rows.Next() {
		var item TraceEvent
		if err := rows.Scan(&item.EventID, &item.SessionID, &item.SensorID, &item.NodeID, &item.Transport,
			&item.Target, &item.Method, &item.Signals, &item.CredentialID, &item.PlacementID,
			&item.SourceRef, &item.Created, &item.KeyScheme); err != nil {
			return chain, err
		}
		if item.EventID == eventID {
			chain.CredentialID, chain.PlacementID = item.CredentialID, item.PlacementID
		}
		if !seenProtocol[item.Transport] {
			seenProtocol[item.Transport] = true
			chain.Protocols = append(chain.Protocols, item.Transport)
		}
		if item.KeyScheme != "" && !seenScheme[item.KeyScheme] {
			seenScheme[item.KeyScheme] = true
			chain.KeySchemes = append(chain.KeySchemes, item.KeyScheme)
		}
		chain.Events = append(chain.Events, item)
	}
	if err := rows.Err(); err != nil {
		return chain, err
	}
	if len(chain.Events) > 0 {
		chain.FirstSeen = chain.Events[0].Created
		chain.LastSeen = chain.Events[len(chain.Events)-1].Created
	}
	if chain.CredentialID == "" {
		// The root may be a later event; take the first bound credential.
		for _, item := range chain.Events {
			if item.CredentialID != "" {
				chain.CredentialID, chain.PlacementID = item.CredentialID, item.PlacementID
				break
			}
		}
	}
	chain.Complete = len(chain.KeySchemes) <= 1
	if len(chain.KeySchemes) > 1 {
		chain.Warning = "链上混有 derived_v1 与 per_node_fallback，跨节点部分可能不完整"
	} else if len(chain.KeySchemes) == 1 && chain.KeySchemes[0] == "per_node_fallback" {
		chain.Warning = "key_scheme=per_node_fallback：本链不保证跨节点完整"
	}
	chain.Boundaries = []string{
		"链只覆盖同一 correlation_key 的事件；未使用该 token 的后续动作不在链内。",
		"没有 token 的登录是 unattributed_login，不会被并入任何链。",
		"NAT 后不同操作者共享 peer_ref 时，只靠 correlation_key 仍不能区分身份。",
		"事件回执证明系统记录了交互，不证明客户端读取或理解了内容。",
		"key_scheme=per_node_fallback 时，只有单节点链可信；跨节点链可能缺少事件。",
	}
	return chain, nil
}
