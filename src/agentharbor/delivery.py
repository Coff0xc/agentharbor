import sqlite3
import time
from collections import OrderedDict
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from agentharbor.models import Observation


class QueueFull(Exception):
    pass


class Outbox:
    def __init__(self, path: Path, limit: int):
        self.path, self.limit = path, limit

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self.path, timeout=5)
        try:
            with db:
                yield db
        finally:
            db.close()

    def initialize(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connection() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute(
                "CREATE TABLE IF NOT EXISTS outbox(id TEXT PRIMARY KEY,payl"
                "oad TEXT NOT NULL,created REAL NOT NULL)"
            )

    def put(self, obs: Observation) -> None:
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0] >= self.limit:
                raise QueueFull("Durable queue capacity reached")
            db.execute(
                "INSERT OR IGNORE INTO outbox VALUES(?,?,?)",
                (str(obs.event_id), obs.model_dump_json(), time.time()),
            )

    def remove(self, event_id: str) -> None:
        with self.connection() as db:
            db.execute("DELETE FROM outbox WHERE id=?", (event_id,))

    def pending(self) -> int:
        with self.connection() as db:
            return int(db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0])

    def batch(self) -> list[Observation]:
        with self.connection() as db:
            return [
                Observation.model_validate_json(row[0])
                for row in db.execute("SELECT payload FROM outbox ORDER BY created,id LIMIT 50")
            ]


class RateLimiter:
    def __init__(self, limit: int):
        self.limit = limit
        self.entries: OrderedDict[str, tuple[float, int]] = OrderedDict()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        start, count = self.entries.pop(key, (now, 0))
        if now - start >= 60:
            start, count = now, 0
        self.entries[key] = (start, count + 1)
        if len(self.entries) > 4096:
            self.entries.popitem(last=False)
        return count < self.limit
