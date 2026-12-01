import hashlib
import hmac
import json
import sqlite3
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
 id TEXT PRIMARY KEY, sensor_id TEXT NOT NULL, session_key TEXT NOT NULL,
 peer_ref TEXT NOT NULL, transport TEXT NOT NULL, first_seen REAL NOT NULL,
 last_seen REAL NOT NULL, steps INTEGER NOT NULL, state TEXT NOT NULL,
 score INTEGER NOT NULL, classification TEXT NOT NULL, signals TEXT NOT NULL,
 cwd TEXT NOT NULL, canary TEXT NOT NULL, targets TEXT NOT NULL,
 UNIQUE(sensor_id, session_key)
);
CREATE TABLE IF NOT EXISTS events (
 id TEXT PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
 seq INTEGER NOT NULL, created REAL NOT NULL, target TEXT NOT NULL,
 method TEXT NOT NULL, signals TEXT NOT NULL, state TEXT NOT NULL,
 score INTEGER NOT NULL, response TEXT NOT NULL, llm_done INTEGER NOT NULL DEFAULT 0,
 UNIQUE(session_id, seq)
);
CREATE INDEX IF NOT EXISTS events_created ON events(created);
CREATE INDEX IF NOT EXISTS events_session ON events(session_id, seq);
CREATE TABLE IF NOT EXISTS requests (
 event_id TEXT PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,
 fingerprint TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_recent ON sessions(last_seen DESC);
CREATE TABLE IF NOT EXISTS policy (id INTEGER PRIMARY KEY CHECK(id=1), value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit (
 id INTEGER PRIMARY KEY, created REAL NOT NULL, action TEXT NOT NULL,
 detail TEXT NOT NULL, previous TEXT NOT NULL, hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS budget (
 day TEXT NOT NULL, session_id TEXT NOT NULL, calls INTEGER NOT NULL,
 PRIMARY KEY(day, session_id)
);
CREATE TABLE IF NOT EXISTS sensors (
 id TEXT PRIMARY KEY, last_seen REAL NOT NULL, pending INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS nodes (
 id TEXT PRIMARY KEY, label TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE,
 persona_seed TEXT NOT NULL, version INTEGER NOT NULL, created REAL NOT NULL,
 revoked INTEGER NOT NULL DEFAULT 0, evidence_key TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS node_policies (
 node_id TEXT PRIMARY KEY REFERENCES nodes(id), value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS event_evidence (
 event_id TEXT PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,
 node_id TEXT NOT NULL REFERENCES nodes(id), sealed TEXT NOT NULL, source_ref TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS evidence_source ON event_evidence(source_ref);
CREATE TABLE IF NOT EXISTS alerts (
 id TEXT PRIMARY KEY, session_id TEXT NOT NULL UNIQUE REFERENCES sessions(id) ON DELETE CASCADE,
 severity TEXT NOT NULL, status TEXT NOT NULL, created REAL NOT NULL, updated REAL NOT NULL,
 version INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS containment (
 session_id TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
 sensor_id TEXT NOT NULL, peer_ref TEXT NOT NULL, expires_at REAL NOT NULL,
 created REAL NOT NULL
);
PRAGMA user_version=2;
"""


def canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


class Store:
    def __init__(self, path: Path, audit_key: str):
        self.path = path
        self.audit_key = audit_key.encode()

    def initialize(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connection() as db:
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version not in (0, 1, 2):
                raise RuntimeError("Unsupported database schema; use the matching release")
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(SCHEMA)
            if "evidence_key" not in {
                row["name"] for row in db.execute("PRAGMA table_info(nodes)")
            }:
                db.execute("ALTER TABLE nodes ADD COLUMN evidence_key TEXT NOT NULL DEFAULT ''")
            db.execute(
                "INSERT OR IGNORE INTO policy VALUES(1, ?)",
                (
                    canonical(
                        {
                            "version": 1,
                            "mode": "observe",
                            "challenge_enabled": False,
                            "sample_percent": 100,
                            "expires_at": None,
                        }
                    ),
                ),
            )

    @contextmanager
    def connection(self, write: bool = False) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=5000")
        try:
            if write:
                db.execute("BEGIN IMMEDIATE")
            yield db
            if write:
                db.commit()
        except BaseException:
            if write:
                db.rollback()
            raise
        finally:
            db.close()

    def audit(self, db: sqlite3.Connection, action: str, detail: dict[str, Any]) -> None:
        row = db.execute("SELECT id, hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        sequence, previous = (row["id"] + 1, row["hash"]) if row else (1, "0" * 64)
        created = time.time()
        value = canonical(detail)
        message = canonical([sequence, created, action, value, previous])
        signature = hmac.new(self.audit_key, message.encode(), hashlib.sha256).hexdigest()
        db.execute(
            "INSERT INTO audit VALUES(?,?,?,?,?,?)",
            (
                sequence,
                created,
                action,
                value,
                previous,
                signature,
            ),
        )

    def policy(self, db: sqlite3.Connection | None = None, node_id: str = "") -> dict[str, Any]:
        if db is None:
            with self.connection(write=True) as conn:
                return self.policy(conn, node_id)
        row = db.execute("SELECT value FROM node_policies WHERE node_id=?", (node_id,)).fetchone()
        scoped = row is not None
        value: dict[str, Any] = json.loads(
            row[0] if scoped else db.execute("SELECT value FROM policy").fetchone()[0]
        )
        if value["expires_at"] is not None and value["expires_at"] <= time.time():
            value.update(mode="observe", challenge_enabled=False, expires_at=None)
            value["version"] += 1
            if scoped:
                db.execute(
                    "UPDATE node_policies SET value=? WHERE node_id=?", (canonical(value), node_id)
                )
            else:
                db.execute("UPDATE policy SET value=? WHERE id=1", (canonical(value),))
            self.audit(db, "policy_expired", {"version": value["version"], "node_id": node_id})
        return value

    def change_policy(self, change: dict[str, Any], node_id: str = "") -> dict[str, Any] | None:
        with self.connection(write=True) as db:
            current = self.policy(db, node_id)
            if change["expected_version"] != current["version"]:
                return None
            value = {
                "version": current["version"] + 1,
                "mode": change["mode"],
                "challenge_enabled": change["challenge_enabled"],
                "sample_percent": change["sample_percent"],
                "expires_at": time.time() + change["ttl_seconds"],
            }
            if node_id:
                db.execute(
                    "INSERT INTO node_policies VALUES(?,?) ON CONFLICT(node_id) "
                    "DO UPDATE SET value=excluded.value",
                    (node_id, canonical(value)),
                )
            else:
                db.execute("UPDATE policy SET value=? WHERE id=1", (canonical(value),))
            self.audit(db, "policy_changed", value | {"node_id": node_id})
            return value

    def reserve_budget(self, session_id: str, daily: int, per_session: int) -> bool:
        day = time.strftime("%Y-%m-%d", time.gmtime())
        with self.connection(write=True) as db:
            used = db.execute(
                "SELECT COALESCE(SUM(calls),0) FROM budget WHERE day=?", (day,)
            ).fetchone()[0]
            row = db.execute(
                "SELECT calls FROM budget WHERE day=? AND session_id=?", (day, session_id)
            ).fetchone()
            if used >= daily or (row and row[0] >= per_session) or per_session == 0:
                return False
            db.execute(
                (
                    "INSERT INTO budget VALUES(?,?,1) ON CONFLICT(day,session_i"
                    "d) DO UPDATE SET calls=calls+1"
                ),
                (day, session_id),
            )
            return True

    def overview(self) -> dict[str, Any]:
        policy = self.policy()
        with self.connection() as db:
            now = time.time()
            counters = dict(
                db.execute(
                    (
                        "SELECT COUNT(*) AS sessions, COALESCE(SUM(steps),0) AS int"
                        "eractions, COALESCE(SUM(classification='suspected_agent'),"
                        "0) AS suspected, COALESCE(SUM(last_seen>?),0) AS active, "
                        "(SELECT COALESCE(SUM(instr(signals,'planted_credential')"
                        ">0),0) FROM sessions) AS planted, (SELECT COUNT(*) FR"
                        "OM events WHERE instr(signals,'planted_credential')>0)"
                        " AS credential_uses, (SELECT COUNT(*) FROM alerts WHER"
                        "E status='open') AS alerts_open FROM sessions"
                    ),
                    (now - 900,),
                ).fetchone()
            )
            states = {
                row["state"]: row["n"]
                for row in db.execute("SELECT state,COUNT(*) n FROM sessions GROUP BY state")
            }
            protocols = {
                row["transport"]: row["n"]
                for row in db.execute(
                    "SELECT transport,COUNT(*) n FROM sessions GROUP BY transport"
                )
            }
            timeline = [
                dict(row)
                for row in db.execute(
                    (
                        "SELECT CAST(created/3600 AS INTEGER)*3600 AS hour,COUNT(*)"
                        " AS count FROM events WHERE created>? GROUP BY hour ORDER "
                        "BY hour"
                    ),
                    (now - 86400,),
                )
            ]
            sensors = [dict(row) for row in db.execute("SELECT * FROM sensors ORDER BY id")]
            day = time.strftime("%Y-%m-%d", time.gmtime())
            calls = db.execute(
                "SELECT COALESCE(SUM(calls),0) FROM budget WHERE day=?", (day,)
            ).fetchone()[0]
            return {
                "counters": counters,
                "states": states,
                "protocols": protocols,
                "timeline": timeline,
                "sensors": sensors,
                "policy": policy,
                "llm_calls_today": calls,
                "server_time": now,
            }

    def sessions(
        self, classification: str = "", limit: int = 50, offset: int = 0, node_id: str = ""
    ) -> list[dict[str, Any]]:
        with self.connection() as db:
            rows = db.execute(
                (
                    "SELECT id,sensor_id,peer_ref,transport,first_seen,last_see"
                    "n,steps,state,score,classification,signals FROM sessions W"
                    "HERE (?='' OR classification=?) AND (?='' OR sensor_id IN (?,?)) "
                    "ORDER BY last_seen DESC,id"
                    " LIMIT ? OFFSET ?"
                ),
                (
                    classification,
                    classification,
                    node_id,
                    node_id + "-http",
                    node_id + "-ssh",
                    limit,
                    offset,
                ),
            )
            return [dict(row) | {"signals": json.loads(row["signals"])} for row in rows]

    def session(self, session_id: str, after: int = 0) -> dict[str, Any] | None:
        with self.connection() as db:
            row = db.execute(
                (
                    "SELECT id,sensor_id,peer_ref,transport,first_seen,last_see"
                    "n,steps,state,score,classification,signals FROM sessions W"
                    "HERE id=?"
                ),
                (session_id,),
            ).fetchone()
            if row is None:
                return None
            events = [
                dict(event)
                for event in db.execute(
                    (
                        "SELECT id,seq,created,target,method,signals,state,score,re"
                        "sponse FROM events WHERE session_id=? AND seq>? ORDER BY s"
                        "eq LIMIT 200"
                    ),
                    (session_id, after),
                )
            ]
            for event in events:
                event["signals"] = json.loads(event["signals"])
                event["response"] = json.loads(event["response"])
            return dict(row) | {
                "signals": json.loads(row["signals"]),
                "events": events,
                "next_seq": events[-1]["seq"] if events else after,
            }

    def export(self, limit: int) -> Iterator[str]:
        with self.connection() as db:
            cursor = db.execute(
                (
                    "SELECT e.id,e.created,e.session_id,s.sensor_id,s.peer_ref,"
                    "s.transport,e.seq,e.target,e.method,e.state,e.score,e.sign"
                    "als FROM events e JOIN sessions s ON s.id=e.session_id ORD"
                    "ER BY e.created DESC,e.id LIMIT ?"
                ),
                (limit,),
            )
            for row in cursor:
                value = dict(row)
                value["signals"] = json.loads(value["signals"])
                yield canonical(value) + "\n"

    def audit_entries(self) -> list[dict[str, Any]]:
        with self.connection() as db:
            return [
                dict(row) for row in db.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 100")
            ]

    def verify_audit(self) -> bool:
        previous, sequence = "0" * 64, 1
        with self.connection() as db:
            for row in db.execute("SELECT * FROM audit ORDER BY id"):
                message = canonical(
                    [row["id"], row["created"], row["action"], row["detail"], previous]
                )
                expected = hmac.new(self.audit_key, message.encode(), hashlib.sha256).hexdigest()
                if (
                    row["id"] != sequence
                    or row["previous"] != previous
                    or not hmac.compare_digest(row["hash"], expected)
                ):
                    return False
                previous, sequence = row["hash"], sequence + 1
        return True

    def prune(self, days: int) -> int:
        with self.connection(write=True) as db:
            cutoff = time.time() - days * 86400
            removed = db.execute("DELETE FROM events WHERE created<?", (cutoff,)).rowcount
            db.execute("DELETE FROM sessions WHERE last_seen<?", (cutoff,))
            db.execute("DELETE FROM budget WHERE day<date('now','-2 days')")
            if removed:
                self.audit(db, "retention_pruned", {"events": removed})
            return removed

    def backup(self, destination: Path) -> None:
        destination.parent.mkdir(parents=True, exist_ok=True)
        if destination.exists():
            raise FileExistsError("Backup destination already exists")
        with self.connection() as source:
            target = sqlite3.connect(destination)
            try:
                source.backup(target)
            finally:
                target.close()
