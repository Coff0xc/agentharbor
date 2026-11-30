package investigation

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Coff0xc/agentharbor/internal/nodes"
)

const sourceIdentityLimit = 8

type SourceIdentityItem struct {
	SourceRef  string  `json:"source_ref"`
	PeerIP     string  `json:"peer_ip"`
	NodeID     string  `json:"node_id"`
	SensorID   string  `json:"sensor_id"`
	Protocol   string  `json:"protocol"`
	EventID    string  `json:"event_id"`
	Seq        int     `json:"seq"`
	ObservedAt float64 `json:"observed_at"`
	ReceivedAt float64 `json:"received_at"`
}

type SourceIdentityResult struct {
	SessionID   string               `json:"session_id"`
	Status      string               `json:"status"`
	Items       []SourceIdentityItem `json:"items"`
	Limit       int                  `json:"limit"`
	Truncated   bool                 `json:"truncated"`
	Limitations []string             `json:"limitations"`
}

func (value *Investigation) SourceIdentity(ctx context.Context, sessionID string) (SourceIdentityResult, error) {
	type retainedSource struct {
		sourceRef, eventID, nodeID, sealed string
		seq                                int
		receivedAt                         float64
	}
	result := SourceIdentityResult{
		SessionID: sessionID, Status: "unavailable", Items: []SourceIdentityItem{}, Limit: sourceIdentityLimit,
		Limitations: []string{
			"地址来自节点采证时记录的连接对端，不代表人员身份或地理位置。",
			"代理、NAT 或共享出口可能对应多个操作者；已过期或未采集的证据无法恢复。",
		},
	}
	var session sessionValue
	retained := []retainedSource{}
	err := value.Store.Write(ctx, func(tx *sql.Tx) error {
		var found bool
		var err error
		session, found, err = querySession(ctx, tx, sessionID)
		if err != nil {
			return err
		}
		if !found {
			return ErrNotFound
		}
		rows, err := tx.QueryContext(ctx, `WITH representatives AS (
			SELECT e.source_ref,MAX(v.seq) AS seq FROM events v
			JOIN event_evidence e ON e.event_id=v.id
			WHERE v.session_id=? AND e.source_ref!=''
			GROUP BY e.source_ref ORDER BY seq DESC,e.source_ref LIMIT ?
		)
		SELECT e.source_ref,v.id,v.seq,v.created,e.node_id,e.sealed
		FROM representatives r JOIN events v ON v.session_id=? AND v.seq=r.seq
		JOIN event_evidence e ON e.event_id=v.id AND e.source_ref=r.source_ref
		ORDER BY v.seq DESC,e.source_ref`, sessionID, sourceIdentityLimit+1, sessionID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var item retainedSource
			if err := rows.Scan(&item.sourceRef, &item.eventID, &item.seq, &item.receivedAt, &item.nodeID, &item.sealed); err != nil {
				rows.Close()
				return err
			}
			retained = append(retained, item)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		result.Truncated = len(retained) > sourceIdentityLimit
		if result.Truncated {
			retained = retained[:sourceIdentityLimit]
		}
		// Commit the access record before opening sensitive evidence, including failed reads.
		return value.Store.Audit(ctx, tx, "source_identity_accessed", map[string]any{
			"session_id": sessionID, "count": len(retained), "truncated": result.Truncated,
		})
	})
	if err != nil {
		return SourceIdentityResult{}, err
	}
	for _, row := range retained {
		if err := ctx.Err(); err != nil {
			return SourceIdentityResult{}, err
		}
		if value.Nodes == nil {
			return SourceIdentityResult{}, errors.New("evidence key unavailable")
		}
		observation, err := value.Nodes.OpenEvidence(ctx, row.nodeID, row.sealed)
		if contextErr := ctx.Err(); contextErr != nil {
			return SourceIdentityResult{}, contextErr
		}
		if err != nil {
			return SourceIdentityResult{}, err
		}
		identity := nodes.Identity{ID: row.nodeID}
		if observation.EventID.String() != row.eventID || observation.SensorID != session.SensorID ||
			observation.Protocol != session.Transport || !identity.Owns(session.SensorID, session.Transport) {
			return SourceIdentityResult{}, errors.New("source evidence binding mismatch")
		}
		result.Items = append(result.Items, SourceIdentityItem{
			SourceRef: row.sourceRef, PeerIP: observation.PeerIP, NodeID: row.nodeID,
			SensorID: observation.SensorID, Protocol: observation.Protocol,
			EventID: row.eventID, Seq: row.seq, ObservedAt: observation.ObservedAt, ReceivedAt: row.receivedAt,
		})
	}
	if err := ctx.Err(); err != nil {
		return SourceIdentityResult{}, err
	}
	if len(result.Items) > 0 {
		result.Status = "available"
	}
	return result, nil
}
