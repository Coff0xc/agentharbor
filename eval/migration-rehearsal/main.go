// Command migration-rehearsal builds a schema-8 database with synthetic rows,
// opens it with the current store (schema 11), and prints what changed.
// Local rehearsal only; it never touches production data.
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Coff0xc/agentharbor/internal/store"

	_ "modernc.org/sqlite"
)

const schema8 = `
PRAGMA user_version=8;
CREATE TABLE nodes(id TEXT PRIMARY KEY,label TEXT NOT NULL,token_hash TEXT NOT NULL UNIQUE,persona_seed TEXT NOT NULL,version INTEGER NOT NULL,created REAL NOT NULL,revoked INTEGER NOT NULL);
CREATE TABLE sessions(id TEXT PRIMARY KEY,sensor_id TEXT NOT NULL,session_key TEXT NOT NULL,peer_ref TEXT NOT NULL,transport TEXT NOT NULL,first_seen REAL NOT NULL,last_seen REAL NOT NULL,steps INTEGER NOT NULL,state TEXT NOT NULL,score INTEGER NOT NULL,classification TEXT NOT NULL,signals TEXT NOT NULL,cwd TEXT NOT NULL,canary TEXT NOT NULL,targets TEXT NOT NULL,UNIQUE(sensor_id,session_key));
CREATE TABLE events(id TEXT PRIMARY KEY,session_id TEXT NOT NULL REFERENCES sessions(id),seq INTEGER NOT NULL,created REAL NOT NULL,target TEXT NOT NULL,method TEXT NOT NULL,signals TEXT NOT NULL,state TEXT NOT NULL,score INTEGER NOT NULL,response TEXT NOT NULL,llm_done INTEGER NOT NULL DEFAULT 0,UNIQUE(session_id,seq));
CREATE TABLE requests(event_id TEXT PRIMARY KEY REFERENCES events(id),fingerprint TEXT NOT NULL);
CREATE TABLE decoys(id TEXT PRIMARY KEY,node_id TEXT NOT NULL,transport TEXT NOT NULL,label TEXT NOT NULL,locator TEXT NOT NULL UNIQUE,body TEXT NOT NULL,media_type TEXT NOT NULL,status TEXT NOT NULL,version INTEGER NOT NULL,created REAL NOT NULL,updated REAL NOT NULL);
CREATE TABLE decoy_hits(event_id TEXT PRIMARY KEY,decoy_id TEXT NOT NULL,generation INTEGER NOT NULL,disposition TEXT NOT NULL DEFAULT 'unknown',created REAL NOT NULL);
CREATE TABLE decoy_hit_outcomes(event_id TEXT PRIMARY KEY,outcome TEXT NOT NULL,method TEXT NOT NULL,created REAL NOT NULL);
`

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	dir, err := os.MkdirTemp("", "migration-rehearsal-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "control.db")
	raw, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		return err
	}
	if _, err := raw.Exec(schema8); err != nil {
		return err
	}
	seed := []string{
		`INSERT INTO nodes(id,label,token_hash,persona_seed,version,created,revoked) VALUES('edge-01','Old node','hash-1','seed',1,1,0)`,
		`INSERT INTO sessions(id,sensor_id,session_key,peer_ref,transport,first_seen,last_seen,steps,state,score,classification,signals,cwd,canary,targets) VALUES('s-old','edge-01-ssh','session-old','peer-old','ssh',1,1,1,'observed',0,'unknown','[]','/','','[]')`,
		`INSERT INTO events(id,session_id,seq,created,target,method,signals,state,score,response) VALUES('e-old','s-old',1,1,'ssh_login','SSH','[]','observed',0,'{}')`,
		`INSERT INTO decoys(id,node_id,transport,label,locator,body,media_type,status,version,created,updated) VALUES('d-old','edge-01','http','Old decoy','/lures/aaaa','body','text/plain','active',1,1,1)`,
		`INSERT INTO decoy_hits(event_id,decoy_id,generation,disposition,created) VALUES('e-hit','d-old',1,'malicious',1)`,
		`INSERT INTO decoy_hit_outcomes(event_id,outcome,method,created) VALUES('e-hit','resolved','GET',1)`,
	}
	for _, statement := range seed {
		if _, err := raw.Exec(statement); err != nil {
			return err
		}
	}
	if err := raw.Close(); err != nil {
		return err
	}
	ctx := context.Background()
	migrated, err := store.Open(ctx, path, "audit-key")
	if err != nil {
		return fmt.Errorf("migration failed: %w", err)
	}
	defer migrated.Close()
	report := map[string]any{"note": "local rehearsal with synthetic schema-8 rows; not production data"}
	var version int
	if err := migrated.DB.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	report["schema_version"] = version
	var delivery, correlation, scheme string
	if err := migrated.DB.QueryRow("SELECT delivery_state FROM decoy_hit_outcomes WHERE event_id='e-hit'").Scan(&delivery); err != nil {
		return err
	}
	if err := migrated.DB.QueryRow("SELECT correlation_key,key_scheme FROM sessions WHERE id='s-old'").Scan(&correlation, &scheme); err != nil {
		return err
	}
	report["legacy_delivery_state"] = delivery
	report["legacy_correlation_key"] = correlation
	report["legacy_key_scheme"] = scheme
	// New rows coexist with migrated legacy rows.
	if _, err := migrated.DB.Exec(`INSERT INTO sessions(id,sensor_id,session_key,peer_ref,transport,first_seen,last_seen,steps,state,score,classification,signals,cwd,canary,targets,correlation_key,key_scheme) VALUES('s-new','edge-01-ssh','session-new','peer-new','ssh',2,2,1,'observed',0,'unknown','[]','/','','[]','cafebabecafebabe','derived_v1')`); err != nil {
		return err
	}
	var oldCount, newCount int
	if err := migrated.DB.QueryRow("SELECT COUNT(*) FROM sessions WHERE correlation_key=''").Scan(&oldCount); err != nil {
		return err
	}
	if err := migrated.DB.QueryRow("SELECT COUNT(*) FROM sessions WHERE correlation_key<>''").Scan(&newCount); err != nil {
		return err
	}
	report["legacy_sessions_without_chain"] = oldCount
	report["new_sessions_with_chain"] = newCount
	// 2.10 increment: deployment stages must exist and start empty.
	var deployTable int
	if err := migrated.DB.QueryRow("SELECT COUNT(*) FROM scenario_deployments").Scan(&deployTable); err != nil {
		return err
	}
	report["deployment_rows"] = deployTable
	report["public_ai_adapter"] = "served by `serve publicai`; not exercised by this migration rehearsal"
	report["rollback"] = "schema 11 is newer than the 2.8 binary; downgrade requires restoring the pre-upgrade backup. There is no in-place down-migration."
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(report)
}
