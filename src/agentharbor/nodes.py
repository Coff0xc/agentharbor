import base64
import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from cryptography.fernet import Fernet
from pydantic import BaseModel, ConfigDict, Field, field_validator

from agentharbor.store import Store

NODE_PATTERN = r"^[a-z0-9][a-z0-9-]{0,31}$"


class NodeCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=NODE_PATTERN)
    label: str = Field(min_length=1, max_length=64, pattern=r"^[\w .-]+$")
    control_url: str = Field(max_length=512)

    @field_validator("control_url")
    @classmethod
    def validate_url(cls, value: str) -> str:
        endpoint = urlsplit(value)
        if (
            endpoint.scheme not in {"http", "https"}
            or not endpoint.hostname
            or endpoint.username
            or endpoint.password
            or endpoint.query
            or endpoint.fragment
            or endpoint.path not in {"", "/"}
            or any(character.isspace() for character in value)
            or (
                endpoint.scheme != "https"
                and endpoint.hostname not in {"127.0.0.1", "localhost", "::1"}
            )
        ):
            raise ValueError("Use an HTTPS origin; HTTP is allowed only on loopback")
        # Accessing port also rejects invalid or out-of-range port syntax.
        _ = endpoint.port
        return value.rstrip("/")


class NodeVersion(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_version: int = Field(ge=1)


class NodeConflict(Exception):
    pass


class NodeLimit(Exception):
    pass


@dataclass(frozen=True)
class NodeIdentity:
    id: str
    persona_seed: str
    evidence_key: str = field(default="", repr=False)

    def owns(self, sensor_id: str, transport: str = "") -> bool:
        if transport:
            return sensor_id == f"{self.id}-{transport}"
        return sensor_id in {self.id + "-http", self.id + "-ssh"}


class NodeRegistry:
    def __init__(self, store: Store, limit: int):
        self.store, self.limit = store, limit
        self.vault = Fernet(
            base64.urlsafe_b64encode(
                hmac.new(store.audit_key, b"node-evidence-wrapping-v1", hashlib.sha256).digest()
            )
        )

    def evidence_key(self, node_id: str) -> str:
        with self.store.connection() as db:
            row = db.execute("SELECT evidence_key FROM nodes WHERE id=?", (node_id,)).fetchone()
        if row is None or not row[0]:
            raise ValueError("Evidence key unavailable")
        return self.vault.decrypt(row[0].encode()).decode()

    @staticmethod
    def token_hash(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    def authenticate(self, token: str) -> NodeIdentity | None:
        with self.store.connection() as db:
            row = db.execute(
                "SELECT id,persona_seed,evidence_key FROM nodes WHERE token_hash=? AND revoked=0",
                (self.token_hash(token),),
            ).fetchone()
            return (
                NodeIdentity(
                    row["id"],
                    row["persona_seed"],
                    self.vault.decrypt(row["evidence_key"].encode()).decode()
                    if row["evidence_key"]
                    else "",
                )
                if row
                else None
            )

    def require(self, node_id: str) -> None:
        with self.store.connection() as db:
            if not db.execute("SELECT 1 FROM nodes WHERE id=?", (node_id,)).fetchone():
                raise KeyError(node_id)

    def create(self, value: NodeCreate) -> dict[str, Any]:
        token, privacy, seed = (
            secrets.token_urlsafe(48),
            secrets.token_urlsafe(48),
            secrets.token_hex(32),
        )
        evidence_key = Fernet.generate_key().decode()
        with self.store.connection(write=True) as db:
            if db.execute("SELECT 1 FROM nodes WHERE id=?", (value.id,)).fetchone():
                raise NodeConflict("Node identity already exists")
            if db.execute("SELECT COUNT(*) FROM nodes").fetchone()[0] >= self.limit:
                raise NodeLimit("Node capacity reached; rotate a retired identity to reuse it")
            db.execute(
                "INSERT INTO nodes VALUES(?,?,?,?,1,?,0,?)",
                (
                    value.id,
                    value.label,
                    self.token_hash(token),
                    seed,
                    time.time(),
                    self.vault.encrypt(evidence_key.encode()).decode(),
                ),
            )
            self.store.audit(db, "node_created", {"node_id": value.id, "version": 1})
        deployment = (
            "# Private node credentials. Store with mode 600; never commit.\n"
            f"TRAP_NODE_ID={value.id}\nTRAP_SENSOR_ID={value.id}-http\n"
            f"TRAP_SENSOR_TOKEN={token}\nTRAP_PRIVACY_KEY={privacy}\n"
            f"TRAP_PERSONA_SEED={seed}\nTRAP_CONTROL_URL={value.control_url}\n"
            f"TRAP_EVIDENCE_KEY={evidence_key}\n"
            "TRAP_PUBLIC_BIND=127.0.0.1\nTRAP_HTTP_PORT=8080\nTRAP_SSH_PORT=2222\n"
            "TRAP_MCP_ENABLED=false\n"
            "TRAP_SSH_RECORDING=true\n"
            "AGENTHARBOR_IMAGE=agentharbor:1.2.0\n"
        )
        return {"id": value.id, "version": 1, "deployment_env": deployment}

    def credential(self, node_id: str, expected_version: int, rotate: bool) -> dict[str, Any]:
        token = secrets.token_urlsafe(48) if rotate else ""
        with self.store.connection(write=True) as db:
            row = db.execute("SELECT version FROM nodes WHERE id=?", (node_id,)).fetchone()
            if row is None:
                raise KeyError(node_id)
            if row["version"] != expected_version:
                raise NodeConflict("Node version changed")
            db.execute(
                "UPDATE nodes SET token_hash=?,version=version+1,revoked=? WHERE id=?",
                (self.token_hash(token or secrets.token_urlsafe(48)), int(not rotate), node_id),
            )
            self.store.audit(
                db,
                "node_rotated" if rotate else "node_revoked",
                {"node_id": node_id, "version": expected_version + 1},
            )
        result: dict[str, Any] = {
            "id": node_id,
            "version": expected_version + 1,
            "revoked": not rotate,
        }
        if rotate:
            result["sensor_token"] = token
        return result

    def list(self) -> list[dict[str, Any]]:
        now = time.time()
        with self.store.connection() as db:
            result = []
            for row in db.execute("SELECT id,label,version,created,revoked FROM nodes ORDER BY id"):
                node = dict(row)
                node["sensors"] = [
                    dict(sensor)
                    for sensor in db.execute(
                        "SELECT * FROM sensors WHERE id IN (?,?) ORDER BY id",
                        (row["id"] + "-http", row["id"] + "-ssh"),
                    )
                ]
                node["online"] = (
                    not row["revoked"]
                    and len(node["sensors"]) == 2
                    and all(now - sensor["last_seen"] < 90 for sensor in node["sensors"])
                )
                node["pending"] = sum(sensor["pending"] for sensor in node["sensors"])
                node["sessions"] = db.execute(
                    "SELECT COUNT(*) FROM sessions WHERE sensor_id IN (?,?)",
                    (row["id"] + "-http", row["id"] + "-ssh"),
                ).fetchone()[0]
                node["policy_override"] = (
                    db.execute(
                        "SELECT 1 FROM node_policies WHERE node_id=?", (row["id"],)
                    ).fetchone()
                    is not None
                )
                result.append(node)
            return result
