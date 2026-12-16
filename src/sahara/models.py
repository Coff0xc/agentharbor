from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

Signal = Literal[
    "sensitive_path",
    "sql_probe",
    "shell_probe",
    "scanner",
    "semantic_followup",
    "agent_trace",
    "instruction_override",
    # Go emits these too (internal/model.validSignals); the Python center
    # must accept them or the Go terminal's outbox delivery 422s.
    "planted_credential",
    "unattributed_login",
    "unknown_key",
]
Target = Literal[
    "root",
    "login",
    "config",
    "robots",
    "status",
    "projects",
    "debug",
    "canary",
    "unknown",
    "ssh_login",
    "pwd",
    "ls",
    "cat_config",
    "cat_passwd",
    "cd_app",
    "cd_root",
    "id",
    "uname",
    "whoami",
    "help",
    "exit",
    # Go emits these too (internal/model.validTargets); same 422 risk as Signal.
    "managed_decoy",
    "ssh_connection",
    "ai_api",
]


class Observation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    event_id: UUID
    sensor_id: str = Field(pattern=r"^[a-z0-9-]{1,40}$")
    session_key: str = Field(pattern=r"^[a-f0-9]{64}$")
    peer_ref: str = Field(pattern=r"^[a-f0-9]{24}$")
    transport: Literal["http", "ssh"]
    target: Target
    method: Literal["GET", "POST", "HEAD", "OTHER", "SSH"] = "GET"
    signals: list[Signal] = Field(default_factory=list, max_length=7)
    canary: str = Field(default="", max_length=32, pattern=r"^[a-f0-9]*$")
    respond: bool = True
    evidence: str = Field(default="", max_length=14336, pattern=r"^[A-Za-z0-9_=-]*$")


class Reply(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: int = Field(default=200, ge=200, le=599)
    body: str = Field(max_length=8192)
    media_type: Literal["text/plain", "text/html", "application/json"] = "text/plain"
    source: Literal["rules", "llm", "fallback"] = "rules"
    session_id: str = ""


class PolicyChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_version: int = Field(ge=1)
    mode: Literal["observe", "adaptive", "paused"]
    challenge_enabled: bool = False
    sample_percent: int = Field(default=100, ge=0, le=100)
    ttl_seconds: int = Field(default=3600, ge=60, le=86400)
