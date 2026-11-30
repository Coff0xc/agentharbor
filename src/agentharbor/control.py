import asyncio
import contextlib
import hmac
import logging
import shutil
import sqlite3
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any
from uuid import UUID

import httpx
from cryptography.fernet import InvalidToken
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from agentharbor.config import Settings
from agentharbor.engine import CapacityError, Engine
from agentharbor.evidence import open_evidence
from agentharbor.investigation import AlertChange, ContainmentChange, Investigation, RecordNotFound
from agentharbor.llm import ModelBroker
from agentharbor.models import Observation, PolicyChange, Reply
from agentharbor.nodes import (
    NodeConflict,
    NodeCreate,
    NodeIdentity,
    NodeLimit,
    NodeRegistry,
    NodeVersion,
)
from agentharbor.persona import Persona
from agentharbor.privacy import digest
from agentharbor.store import Store

logger = logging.getLogger("agentharbor")
UI = Path(__file__).parent / "web"


class TerminalMetrics(BaseModel):
    model_config = ConfigDict(extra="forbid")
    connections: int = Field(ge=0, le=1024)
    commands: int = Field(ge=0, le=2**63 - 1)
    rejected: int = Field(ge=0, le=2**63 - 1)
    errors: int = Field(ge=0, le=2**63 - 1)


class Heartbeat(BaseModel):
    sensor_id: str = Field(pattern=r"^[a-z0-9-]{1,40}$")
    pending: int = Field(ge=0, le=100000)
    terminal: TerminalMetrics | None = None


def create_control(settings: Settings | None = None) -> FastAPI:
    config = settings or Settings()
    config.require_secrets("control")
    store = Store(config.state_dir / "control.db", config.audit_key.get_secret_value())
    engine = Engine(store, config.max_events, Persona.from_settings(config))
    nodes = NodeRegistry(store, config.max_nodes)
    investigation = Investigation(store, nodes)

    async def maintenance() -> None:
        while True:
            try:
                await asyncio.to_thread(store.prune, config.retention_days)
                await asyncio.to_thread(store.policy)
            except sqlite3.Error:
                logger.error('{"event":"maintenance_failed"}')
            await asyncio.sleep(60)

    @asynccontextmanager
    async def lifespan(app: FastAPI):  # type: ignore[no-untyped-def]
        await asyncio.to_thread(store.initialize)
        async with httpx.AsyncClient(
            timeout=config.llm_timeout,
            follow_redirects=False,
            trust_env=False,
            limits=httpx.Limits(max_connections=4),
        ) as client:
            app.state.broker = ModelBroker(config, store, client)
            task = asyncio.create_task(maintenance())
            try:
                yield
            finally:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task

    app = FastAPI(
        title="AgentHarbor Control",
        version="1.2.0",
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.store, app.state.config = store, config
    app.state.inflight = 0
    app.state.auth_failures = 0
    app.state.ingest_failures = 0
    app.state.model_lock = asyncio.Lock()
    terminal_metrics: dict[str, tuple[float, TerminalMetrics]] = {}
    security = HTTPBearer(auto_error=False)

    def authenticate(credentials: HTTPAuthorizationCredentials | None, expected: str) -> None:
        actual = credentials.credentials if credentials else ""
        if not actual or not hmac.compare_digest(actual.encode(), expected.encode()):
            app.state.auth_failures += 1
            raise HTTPException(
                401, detail={"code": "unauthorized"}, headers={"WWW-Authenticate": "Bearer"}
            )

    def administrator(
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(security)],
    ) -> None:
        authenticate(credentials, config.admin_token.get_secret_value())

    def sensor(
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(security)],
    ) -> NodeIdentity | None:
        token = credentials.credentials if credentials else ""
        identity = nodes.authenticate(token) if token and len(token) <= 256 else None
        if identity:
            return identity
        if config.allow_legacy_sensors:
            authenticate(credentials, config.sensor_token.get_secret_value())
            return None
        app.state.auth_failures += 1
        raise HTTPException(401, detail={"code": "unauthorized"})

    def authorize_sensor(
        identity: NodeIdentity | None, sensor_id: str, transport: str = ""
    ) -> None:
        if identity:
            allowed = identity.owns(sensor_id, transport)
        else:
            # The migration token cannot impersonate a registered node.
            with store.connection() as db:
                allowed = (
                    db.execute(
                        "SELECT 1 FROM nodes WHERE ? IN (id || '-http', id || '-ssh')",
                        (sensor_id,),
                    ).fetchone()
                    is None
                )
        if not allowed:
            app.state.auth_failures += 1
            raise HTTPException(403, detail={"code": "node_identity_mismatch"})

    def require_node(node_id: str) -> None:
        try:
            nodes.require(node_id)
        except KeyError as exc:
            raise HTTPException(404, detail={"code": "node_not_found"}) from exc

    @app.exception_handler(NodeConflict)
    async def node_conflict(request: Request, error: NodeConflict) -> JSONResponse:
        return JSONResponse({"detail": {"code": "node_conflict"}}, status_code=409)

    @app.exception_handler(NodeLimit)
    async def node_limit(request: Request, error: NodeLimit) -> JSONResponse:
        return JSONResponse({"detail": {"code": "node_capacity_reached"}}, status_code=409)

    @app.exception_handler(RecordNotFound)
    async def record_missing(request: Request, error: RecordNotFound) -> JSONResponse:
        return JSONResponse({"detail": {"code": "record_not_found"}}, status_code=404)

    @app.exception_handler(InvalidToken)
    async def evidence_unavailable(request: Request, error: InvalidToken) -> JSONResponse:
        logger.error('{"event":"evidence_integrity_failed"}')
        return JSONResponse({"detail": {"code": "evidence_integrity_failed"}}, status_code=503)

    @app.middleware("http")
    async def bounds(request: Request, call_next: Any):  # type: ignore[no-untyped-def]
        if app.state.inflight >= 128:
            return JSONResponse({"detail": {"code": "busy"}}, status_code=503)
        # Enforce streamed body limits as well as Content-Length; no raw inputs enter logs.
        if request.method in {"POST", "PUT", "PATCH"}:
            body = bytearray()
            try:
                async with asyncio.timeout(5):
                    async for chunk in request.stream():
                        body.extend(chunk)
                        if len(body) > 16384:
                            return JSONResponse(
                                {"detail": {"code": "body_too_large"}}, status_code=413
                            )
            except TimeoutError:
                return JSONResponse({"detail": {"code": "request_timeout"}}, status_code=408)
            request._body = bytes(body)
        app.state.inflight += 1
        try:
            response = await call_next(request)
        finally:
            app.state.inflight -= 1
        response.headers.update(
            {
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "X-Frame-Options": "DENY",
                "Content-Security-Policy": (
                    "default-src 'self'; script-src 'self'; style-src 'self'; i"
                    "mg-src 'self' data:; connect-src 'self'; frame-ancestors '"
                    "none'; base-uri 'none'; form-action 'self'"
                ),
            }
        )
        return response

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request: Request, error: RequestValidationError) -> JSONResponse:
        return JSONResponse(
            {
                "detail": {
                    "code": "validation_failed",
                    "fields": [list(e["loc"]) for e in error.errors()],
                }
            },
            status_code=422,
        )

    @app.exception_handler(sqlite3.Error)
    async def database_error(request: Request, error: sqlite3.Error) -> JSONResponse:
        app.state.ingest_failures += 1
        logger.error('{"event":"storage_unavailable"}')
        return JSONResponse({"detail": {"code": "storage_unavailable"}}, status_code=503)

    @app.get("/healthz")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    def ready() -> dict[str, str]:
        with store.connection() as db:
            db.execute("SELECT 1").fetchone()
        if shutil.disk_usage(config.state_dir).free < config.minimum_disk_mb * 1024 * 1024:
            raise HTTPException(503, detail={"code": "disk_pressure"})
        return {"status": "ready"}

    @app.post("/internal/v1/interact", response_model=Reply)
    async def interact(
        obs: Observation, identity: Annotated[NodeIdentity | None, Depends(sensor)]
    ) -> Reply:
        authorize_sensor(identity, obs.sensor_id, obs.transport)
        node_id = identity.id if identity else ""
        source_ref = ""
        if obs.evidence:
            if identity is None or not identity.evidence_key:
                raise HTTPException(400, detail={"code": "registered_evidence_required"})
            try:
                evidence = open_evidence(identity.evidence_key, obs.evidence)
                if (
                    evidence["event_id"] != str(obs.event_id)
                    or evidence["sensor_id"] != obs.sensor_id
                    or evidence["protocol"] != obs.transport
                ):
                    raise ValueError("Evidence identity mismatch")
                source_ref = digest(
                    config.privacy_key.get_secret_value(), "source-v1:" + evidence["peer_ip"], 32
                )
            except (InvalidToken, ValueError) as exc:
                raise HTTPException(400, detail={"code": "invalid_evidence"}) from exc
        selected_engine = (
            Engine(store, config.max_events, Persona.from_seed(identity.persona_seed), node_id)
            if identity
            else engine
        )
        try:
            reply = await asyncio.to_thread(selected_engine.interact, obs, source_ref)
        except CapacityError as exc:
            raise HTTPException(503, detail={"code": "capacity_reached"}) from exc
        except ValueError as exc:
            raise HTTPException(409, detail={"code": "session_conflict"}) from exc
        # Generated text cannot change state; final responses are cached for idempotent replay.
        policy = await asyncio.to_thread(store.policy, node_id=node_id)
        sampled = int(obs.session_key[:8], 16) % 100 < policy["sample_percent"]
        if obs.respond and obs.target == "unknown" and policy["mode"] == "adaptive" and sampled:
            async with app.state.model_lock:
                with store.connection() as db:
                    cached = db.execute(
                        "SELECT response,llm_done FROM events WHERE id=?", (str(obs.event_id),)
                    ).fetchone()
                if cached["llm_done"]:
                    return Reply.model_validate_json(cached["response"])
                message = await app.state.broker.narrative(reply.session_id, obs.transport)
                if message:
                    reply.body, reply.source = message, "llm"
                with store.connection(write=True) as db:
                    db.execute(
                        "UPDATE events SET response=?,llm_done=1 WHERE id=?",
                        (reply.model_dump_json(), str(obs.event_id)),
                    )
        return reply

    @app.post("/internal/v1/heartbeat")
    def heartbeat(
        value: Heartbeat, identity: Annotated[NodeIdentity | None, Depends(sensor)]
    ) -> dict[str, str]:
        authorize_sensor(identity, value.sensor_id)
        if value.terminal is not None and (
            identity is None or not value.sensor_id.endswith("-ssh")
        ):
            raise HTTPException(403, detail={"code": "node_identity_mismatch"})
        import time

        with store.connection(write=True) as db:
            db.execute(
                (
                    "INSERT INTO sensors VALUES(?,?,?) ON CONFLICT(id) DO UPDAT"
                    "E SET last_seen=excluded.last_seen,pending=excluded.pendin"
                    "g"
                ),
                (value.sensor_id, time.time(), value.pending),
            )
        if value.terminal is not None:
            terminal_metrics[value.sensor_id] = (time.time(), value.terminal)
        return {"status": "ok"}

    @app.get("/api/v1/overview", dependencies=[Depends(administrator)])
    def overview() -> dict[str, Any]:
        return store.overview() | {
            "model": {
                "enabled": bool(config.llm_url),
                "daily_limit": config.llm_daily_calls,
                "successes": app.state.broker.successes,
                "failures": app.state.broker.failures,
            }
        }

    @app.get("/api/v1/sessions", dependencies=[Depends(administrator)])
    def sessions(
        classification: str = Query(default="", pattern=r"^(unknown|automation|suspected_agent)?$"),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0, le=10000),
        node_id: str = Query(default="", pattern=r"^(?:[a-z0-9][a-z0-9-]{0,31})?$"),
    ) -> dict[str, Any]:
        return {
            "items": store.sessions(classification, limit, offset, node_id),
            "offset": offset,
            "limit": limit,
        }

    @app.get("/api/v1/sessions/{session_id}", dependencies=[Depends(administrator)])
    def session(session_id: UUID, after: int = Query(default=0, ge=0)) -> dict[str, Any]:
        result = store.session(str(session_id), after)
        if result is None:
            raise HTTPException(404, detail={"code": "session_not_found"})
        return result

    @app.get("/internal/v1/policy")
    def sensor_policy(identity: Annotated[NodeIdentity | None, Depends(sensor)]) -> dict[str, Any]:
        return store.policy(node_id=identity.id if identity else "")

    @app.get("/internal/v1/directives")
    def directives(identity: Annotated[NodeIdentity | None, Depends(sensor)]) -> dict[str, Any]:
        return {
            "items": investigation.directives(identity.id if identity else ""),
            "server_time": time.time(),
        }

    @app.get("/api/v1/sessions/{session_id}/analysis", dependencies=[Depends(administrator)])
    def analysis(session_id: UUID) -> dict[str, Any]:
        return investigation.analysis(str(session_id))

    @app.post("/api/v1/sessions/{session_id}/evidence", dependencies=[Depends(administrator)])
    def reveal_evidence(session_id: UUID, after: int = Query(default=0, ge=0)) -> dict[str, Any]:
        return investigation.evidence(str(session_id), after)

    @app.post("/api/v1/sessions/{session_id}/report", dependencies=[Depends(administrator)])
    def export_report(
        session_id: UUID,
        after: int = Query(default=0, ge=0),
        through: int | None = Query(default=None, ge=1),
    ) -> JSONResponse:
        return JSONResponse(
            investigation.report(str(session_id), after, through),
            headers={
                "Content-Disposition": f'attachment; filename="investigation-{session_id}.json"'
            },
        )

    @app.post("/api/v1/sessions/{session_id}/containment", dependencies=[Depends(administrator)])
    def contain(session_id: UUID, value: ContainmentChange) -> dict[str, Any]:
        return investigation.contain(str(session_id), value.ttl_seconds)

    @app.delete("/api/v1/sessions/{session_id}/containment", dependencies=[Depends(administrator)])
    def release(session_id: UUID) -> dict[str, str]:
        investigation.release(str(session_id))
        return {"status": "released"}

    @app.get("/api/v1/alerts", dependencies=[Depends(administrator)])
    def alerts(
        status: str = Query(default="", pattern=r"^(open|acknowledged|closed)?$"),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0, le=10000),
    ) -> dict[str, Any]:
        return {
            "items": investigation.alerts(status, limit, offset),
            "offset": offset,
            "limit": limit,
        }

    @app.patch("/api/v1/alerts/{alert_id}", dependencies=[Depends(administrator)])
    def change_alert(alert_id: UUID, value: AlertChange) -> dict[str, Any]:
        return investigation.change_alert(str(alert_id), value)

    @app.get("/api/v1/policy", dependencies=[Depends(administrator)])
    def policy() -> dict[str, Any]:
        return store.policy()

    @app.get("/api/v1/nodes", dependencies=[Depends(administrator)])
    def list_nodes() -> dict[str, Any]:
        return {
            "items": nodes.list(),
            "limit": config.max_nodes,
            "legacy_enabled": config.allow_legacy_sensors,
        }

    @app.post("/api/v1/nodes", dependencies=[Depends(administrator)], status_code=201)
    def create_node(value: NodeCreate) -> dict[str, Any]:
        return nodes.create(value)

    @app.post("/api/v1/nodes/{node_id}/credentials", dependencies=[Depends(administrator)])
    def rotate_node(node_id: str, value: NodeVersion) -> dict[str, Any]:
        require_node(node_id)
        return nodes.credential(node_id, value.expected_version, rotate=True)

    @app.delete("/api/v1/nodes/{node_id}/credentials", dependencies=[Depends(administrator)])
    def revoke_node(node_id: str, expected_version: int = Query(ge=1)) -> dict[str, Any]:
        require_node(node_id)
        return nodes.credential(node_id, expected_version, rotate=False)

    @app.get("/api/v1/nodes/{node_id}/policy", dependencies=[Depends(administrator)])
    def node_policy(node_id: str) -> dict[str, Any]:
        require_node(node_id)
        return store.policy(node_id=node_id)

    @app.put("/api/v1/nodes/{node_id}/policy", dependencies=[Depends(administrator)])
    def change_node_policy(node_id: str, value: PolicyChange) -> dict[str, Any]:
        require_node(node_id)
        result = store.change_policy(value.model_dump(), node_id)
        if result is None:
            raise HTTPException(409, detail={"code": "policy_version_conflict"})
        return result

    @app.delete("/api/v1/nodes/{node_id}/policy", dependencies=[Depends(administrator)])
    def reset_node_policy(node_id: str, expected_version: int = Query(ge=1)) -> dict[str, Any]:
        require_node(node_id)
        with store.connection(write=True) as db:
            if store.policy(db, node_id)["version"] != expected_version:
                raise NodeConflict("Policy version changed")
            db.execute("DELETE FROM node_policies WHERE node_id=?", (node_id,))
            store.audit(db, "node_policy_reset", {"node_id": node_id})
            return store.policy(db)

    @app.put("/api/v1/policy", dependencies=[Depends(administrator)])
    def change_policy(value: PolicyChange) -> dict[str, Any]:
        result = store.change_policy(value.model_dump())
        if result is None:
            raise HTTPException(409, detail={"code": "policy_version_conflict"})
        return result

    @app.get("/api/v1/events/export", dependencies=[Depends(administrator)])
    def export(limit: int = Query(default=1000, ge=1, le=10000)) -> StreamingResponse:
        with store.connection(write=True) as db:
            store.audit(db, "events_exported", {"limit": limit})
        return StreamingResponse(
            store.export(limit),
            media_type="application/x-ndjson",
            headers={"Content-Disposition": 'attachment; filename="agentharbor-events.jsonl"'},
        )

    @app.get("/api/v1/audit", dependencies=[Depends(administrator)])
    def audit() -> dict[str, Any]:
        return {"valid": store.verify_audit(), "items": store.audit_entries()}

    @app.get("/metrics", dependencies=[Depends(administrator)])
    def metrics() -> PlainTextResponse:
        data = store.overview()
        registered = nodes.list()
        lines = [
            "# HELP agentharbor_interactions_retained Retained session interaction count.",
            "# TYPE agentharbor_interactions_retained gauge",
            f"agentharbor_interactions_retained {data['counters']['interactions']}",
            "# TYPE agentharbor_sessions_retained gauge",
            f"agentharbor_sessions_retained {data['counters']['sessions']}",
            "# TYPE agentharbor_auth_failures_total counter",
            f"agentharbor_auth_failures_total {app.state.auth_failures}",
            "# TYPE agentharbor_storage_failures_total counter",
            f"agentharbor_storage_failures_total {app.state.ingest_failures}",
            "# TYPE agentharbor_llm_calls_today gauge",
            f"agentharbor_llm_calls_today {data['llm_calls_today']}",
            "# TYPE agentharbor_nodes_registered gauge",
            f"agentharbor_nodes_registered {len(registered)}",
            "# TYPE agentharbor_node_online gauge",
            "# TYPE agentharbor_node_pending gauge",
            *[
                f"# TYPE agentharbor_ssh_{name}_reported gauge"
                for name in ("connections", "commands", "rejected", "errors")
            ],
        ]
        for registered_node in registered:
            node_id = registered_node["id"]
            lines.extend(
                [
                    f'agentharbor_node_online{{node="{node_id}"}} {int(registered_node["online"])}',
                    f'agentharbor_node_pending{{node="{node_id}"}} {registered_node["pending"]}',
                ]
            )
            measured = terminal_metrics.get(node_id + "-ssh")
            if measured and time.time() - measured[0] < 90 and not registered_node["revoked"]:
                for name, value in measured[1].model_dump().items():
                    lines.append(f'agentharbor_ssh_{name}_reported{{node="{node_id}"}} {value}')
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/plain; version=0.0.4")

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(UI / "index.html")

    app.mount("/assets", StaticFiles(directory=UI), name="assets")
    return app
