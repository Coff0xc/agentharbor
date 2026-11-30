import ssl
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.fernet import Fernet
from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="TRAP_", env_file=".env", extra="ignore")

    state_dir: Path = Path("data")
    admin_token: SecretStr = SecretStr("")
    sensor_token: SecretStr = SecretStr("")
    privacy_key: SecretStr = SecretStr("")
    audit_key: SecretStr = SecretStr("")
    sensor_id: str = Field(default="edge-01", pattern=r"^[a-z0-9-]{1,40}$")
    node_id: str = Field(default="", pattern=r"^(?:[a-z0-9][a-z0-9-]{0,31})?$")
    persona_seed: str = Field(default="", pattern=r"^(?:[a-f0-9]{64})?$")
    evidence_key: SecretStr = SecretStr("")
    allow_legacy_sensors: bool = True
    max_nodes: int = Field(default=20, ge=1, le=20)
    control_url: str = "http://127.0.0.1:9000"
    control_ca: Path | None = None
    control_allow_http: bool = False
    retention_days: int = Field(default=7, ge=1, le=365)
    max_events: int = Field(default=100000, ge=100, le=10000000)
    spool_limit: int = Field(default=10000, ge=10, le=100000)
    requests_per_minute: int = Field(default=120, ge=1, le=10000)
    mcp_enabled: bool = False
    ssh_connections: int = Field(default=64, ge=1, le=1024)
    ssh_idle_seconds: int = Field(default=300, ge=1, le=3600)
    ssh_session_seconds: int = Field(default=1800, ge=1, le=86400)
    ssh_recording: bool = True
    ssh_port: int = Field(default=2222, ge=1, le=65535)
    llm_url: str = ""
    llm_model: str = ""
    llm_key: SecretStr = SecretStr("")
    llm_allow_http: bool = False
    llm_daily_calls: int = Field(default=200, ge=0, le=100000)
    llm_session_calls: int = Field(default=3, ge=0, le=20)
    llm_timeout: float = Field(default=3.0, ge=0.1, le=30)
    minimum_disk_mb: int = Field(default=64, ge=0)

    @model_validator(mode="after")
    def endpoints(self) -> "Settings":
        if self.evidence_key.get_secret_value():
            Fernet(self.evidence_key.get_secret_value())
        for endpoint in [self.control_url, self.llm_url]:
            if not endpoint:
                continue
            parsed = urlsplit(endpoint)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                raise ValueError("Endpoint must be an absolute HTTP(S) URL")
            if parsed.username or parsed.password or parsed.query or parsed.fragment:
                raise ValueError("Endpoint must not contain credentials, query, or fragment")
        if self.llm_url:
            if not self.llm_model:
                raise ValueError("TRAP_LLM_MODEL is required with TRAP_LLM_URL")
            if not self.llm_url.startswith("https://") and not self.llm_allow_http:
                raise ValueError("HTTP model endpoints require TRAP_LLM_ALLOW_HTTP=true")
        if self.node_id:
            if not self.persona_seed:
                raise ValueError("Registered nodes require TRAP_PERSONA_SEED")
            if self.sensor_id not in {self.node_id + "-http", self.node_id + "-ssh"}:
                raise ValueError("Sensor identity does not belong to this node")
            control_endpoint = urlsplit(self.control_url)
            if (
                control_endpoint.scheme != "https"
                and control_endpoint.hostname not in {"127.0.0.1", "localhost", "::1"}
                and not self.control_allow_http
            ):
                raise ValueError("Remote nodes require HTTPS")
        return self

    def control_tls(self) -> ssl.SSLContext | bool:
        return ssl.create_default_context(cafile=self.control_ca) if self.control_ca else True

    def require_secrets(self, role: str) -> None:
        names = (
            ["sensor_token", "privacy_key"]
            if role == "sensor"
            else ["sensor_token", "admin_token", "audit_key", "privacy_key"]
        )
        values = [getattr(self, name).get_secret_value() for name in names]
        if any(len(value) < 32 for value in values) or len(set(values)) != len(values):
            raise ValueError("Distinct secrets of at least 32 characters required; run init")
