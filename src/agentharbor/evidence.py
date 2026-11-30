import hashlib
import hmac
import ipaddress
import json
import re
import time
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

from cryptography.fernet import Fernet
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class TerminalCapture(BaseModel):
    model_config = ConfigDict(extra="forbid")
    channel_id: str = Field(default="", pattern=r"^(?:[a-f0-9]{32})?$")
    offset_ms: int = Field(ge=0)
    duration_ms: int = Field(ge=0)
    cwd: str = Field(max_length=256)
    stdin: str = Field(max_length=1024)
    stdout: str = Field(max_length=2048)
    stderr: str = Field(max_length=2048)
    exit_status: int = Field(ge=0, le=255)
    output_truncated: bool = False
    input_rejected: bool = False


class Evidence(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: int = Field(default=1, ge=1, le=2)
    event_id: UUID
    sensor_id: str = Field(pattern=r"^[a-z0-9-]{1,40}$")
    observed_at: float = Field(gt=0, allow_inf_nan=False)
    peer_ip: str = Field(max_length=64)
    protocol: str = Field(pattern=r"^(http|ssh)$")
    summary: str = Field(max_length=2048)
    input_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    indicators: list[str] = Field(default_factory=list, max_length=10)
    terminal: TerminalCapture | None = None

    @field_validator("peer_ip")
    @classmethod
    def validate_peer(cls, value: str) -> str:
        return str(ipaddress.ip_address(value))

    @model_validator(mode="after")
    def terminal_version(self) -> "Evidence":
        if (self.version == 2) != (self.terminal is not None):
            raise ValueError("Terminal evidence requires version 2")
        if self.terminal is not None and self.protocol != "ssh":
            raise ValueError("Terminal evidence requires SSH")
        return self


def redact(value: str) -> str:
    value = re.sub(
        r"(?i)(password|passwd|secret|token|api[_-]?key|authorization)"
        r"(\s*[:=]\s*)([^\s&;]+)",
        r"\1\2[redacted]",
        value,
    )
    value = re.sub(r"(?i)(https?://)[^\s/@]+:[^\s/@]+@", r"\1[redacted]@", value)
    return value[:2048]


def capture(
    key: str,
    peer: str,
    protocol: str,
    summary: str,
    raw: str,
    event_id: UUID,
    sensor_id: str,
    terminal: TerminalCapture | None = None,
) -> str:
    if not key:
        return ""
    indicators = []
    for match in re.finditer(r"https?://[^\s\"'<>]+", raw[:16384], re.I):
        try:
            host = urlsplit(match.group()).hostname
        except ValueError:
            continue
        if host and len(host) <= 253 and host not in indicators:
            indicators.append(host)
        if len(indicators) == 10:
            break
    value = Evidence(
        version=2 if terminal is not None else 1,
        event_id=event_id,
        sensor_id=sensor_id,
        observed_at=time.time(),
        peer_ip=peer,
        protocol=protocol,
        summary=redact(summary)[:256] if terminal is not None else redact(summary),
        input_sha256=hashlib.sha256(raw.encode()).hexdigest(),
        indicators=indicators,
        terminal=terminal,
    )
    sealed = Fernet(key).encrypt(value.model_dump_json(exclude_none=True).encode()).decode()
    if len(sealed) > 14336:
        raise ValueError("Evidence exceeds encrypted envelope limit")
    return sealed


def open_evidence(key: str, sealed: str) -> dict[str, Any]:
    value = Evidence.model_validate_json(Fernet(key).decrypt(sealed.encode()))
    return json.loads(value.model_dump_json())  # type: ignore[no-any-return]


def sign_report(key: bytes, payload: dict[str, Any]) -> dict[str, Any]:
    from agentharbor.store import canonical

    body = canonical(payload).encode()
    return {
        "payload": payload,
        "sha256": hashlib.sha256(body).hexdigest(),
        "signature": hmac.new(key, b"investigation-v1:" + body, hashlib.sha256).hexdigest(),
        "signature_algorithm": "HMAC-SHA256",
    }


def verify_report(key: bytes, report: dict[str, Any]) -> bool:
    payload = report.get("payload")
    if not isinstance(payload, dict) or payload.get("format") != "agentharbor-investigation-v1":
        return False
    expected = sign_report(key, payload)
    return all(
        isinstance(report.get(field), str)
        and hmac.compare_digest(report[field].encode(), expected[field].encode())
        for field in ("sha256", "signature", "signature_algorithm")
    )
