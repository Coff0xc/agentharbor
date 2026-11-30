package store

import (
	"context"
	"database/sql"
	"math"
)

// Optional derived indexes never replace evidence; release compatibility is
// governed separately by the database schema version.
const activitySchema = `
CREATE TABLE IF NOT EXISTS event_commands (
 event_id TEXT PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,command_ref TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS event_commands_ref ON event_commands(command_ref);
`

type ActivityGroup struct {
	SourceRef        string  `json:"source_ref"`
	Sessions         int     `json:"sessions"`
	Connections      int     `json:"connections"`
	Interactions     int     `json:"interactions"`
	Commands         int     `json:"commands"`
	DistinctCommands int     `json:"distinct_commands"`
	FirstSeen        float64 `json:"first_seen"`
	LastSeen         float64 `json:"last_seen"`
	SourceSuppressed bool    `json:"source_suppressed"`
	SampleSessionID  string  `json:"sample_session_id"`
}

type CommandGroup struct {
	SourceRef       string  `json:"source_ref"`
	CommandRef      string  `json:"command_ref"`
	Count           int     `json:"count"`
	FirstSeen       float64 `json:"first_seen"`
	LastSeen        float64 `json:"last_seen"`
	SampleSessionID string  `json:"sample_session_id"`
}

const activityCTE = `WITH activity AS (
 SELECT ee.source_ref,e.created,s.id AS session_id,'' AS connection_id,
 COALESCE(ec.command_ref,'') AS command_ref,1 AS interactions
 FROM events e JOIN sessions s ON s.id=e.session_id JOIN event_evidence ee ON ee.event_id=e.id
 LEFT JOIN event_commands ec ON ec.event_id=e.id
 WHERE e.created>=? AND (?='' OR ee.node_id=?) AND ee.source_ref!=''
 UNION ALL
 SELECT c.source_ref,l.created,'' AS session_id,c.id AS connection_id,'' AS command_ref,0 AS interactions
 FROM ssh_lifecycle l JOIN ssh_connections c ON c.id=l.connection_id
 WHERE l.created>=? AND (?='' OR c.node_id=?)
 ), visible AS (
 SELECT *,EXISTS(SELECT 1 FROM source_rules r WHERE r.source_ref=activity.source_ref
 AND r.revoked=0 AND r.expires_at>?) AS source_suppressed FROM activity
 ) `

func (value *Store) ActivityGroups(ctx context.Context, nodeID, filter string, since, now float64, limit, offset int) ([]ActivityGroup, []CommandGroup, error) {
	if !ValidSourceFilter(filter) || since <= 0 || now < since || math.IsNaN(since) || math.IsNaN(now) ||
		math.IsInf(since, 0) || math.IsInf(now, 0) || limit < 1 || limit > 200 || offset < 0 || offset > 10000 {
		return nil, nil, ErrSourceRuleInvalid
	}
	if filter == "" {
		filter = "exclude"
	}
	groups := []ActivityGroup{}
	commands := []CommandGroup{}
	args := []any{since, nodeID, nodeID, since, nodeID, nodeID, now, filter, filter, filter, limit, offset}
	err := value.Read(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, activityCTE+`SELECT source_ref,
 COUNT(DISTINCT NULLIF(session_id,'')),COUNT(DISTINCT NULLIF(connection_id,'')),SUM(interactions),
 SUM(CASE WHEN command_ref!='' THEN 1 ELSE 0 END),COUNT(DISTINCT NULLIF(command_ref,'')),
 MIN(created),MAX(created),source_suppressed,COALESCE(MAX(NULLIF(session_id,'')),'')
 FROM visible WHERE `+sourceFilterSQL+` GROUP BY source_ref,source_suppressed
 ORDER BY SUM(interactions)+COUNT(DISTINCT NULLIF(connection_id,'')) DESC,MAX(created) DESC,source_ref
 LIMIT ? OFFSET ?`, args...)
		if err != nil {
			return err
		}
		for rows.Next() {
			var item ActivityGroup
			if err := rows.Scan(&item.SourceRef, &item.Sessions, &item.Connections, &item.Interactions,
				&item.Commands, &item.DistinctCommands, &item.FirstSeen, &item.LastSeen, &item.SourceSuppressed, &item.SampleSessionID); err != nil {
				rows.Close()
				return err
			}
			groups = append(groups, item)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		rows, err = tx.QueryContext(ctx, activityCTE+`SELECT source_ref,command_ref,COUNT(*),MIN(created),MAX(created),MAX(session_id)
 FROM visible WHERE command_ref!='' AND `+sourceFilterSQL+` GROUP BY source_ref,command_ref
 HAVING COUNT(*)>1 ORDER BY COUNT(*) DESC,MAX(created) DESC,source_ref,command_ref LIMIT ? OFFSET ?`, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item CommandGroup
			if err := rows.Scan(&item.SourceRef, &item.CommandRef, &item.Count, &item.FirstSeen, &item.LastSeen, &item.SampleSessionID); err != nil {
				return err
			}
			commands = append(commands, item)
		}
		return rows.Err()
	})
	return groups, commands, err
}
