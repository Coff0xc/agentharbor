import asyncio
import contextlib
import logging
import sqlite3
import time
from contextlib import asynccontextmanager
from typing import Any, Literal
from uuid import uuid4

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response

from agentharbor.config import Settings
from agentharbor.delivery import Outbox, QueueFull, RateLimiter
from agentharbor.evidence import capture
from agentharbor.mcp import McpServer
from agentharbor.models import Observation, Reply, Signal, Target
from agentharbor.persona import Persona
from agentharbor.privacy import digest, http_intent

logger = logging.getLogger("agentharbor")


class SensorRuntime:
    def __init__(self, config: Settings, client: httpx.AsyncClient):
        self.config, self.client = config, client
        self.outbox = Outbox(config.state_dir / "outbox.db", config.spool_limit)
        self.rate = RateLimiter(config.requests_per_minute)
        self.persona = Persona.from_settings(config)
        self.inflight = 0
        self.failures = 0
        self.last_warning = -60.0
        self.flush_lock = asyncio.Lock()
        self.directives: list[dict[str, Any]] = []
        self.blocked_requests = 0
        self.last_control = time.monotonic()
        self.mcp = McpServer(self)

    def blocked(self, peer_ref: str) -> bool:
        return any(
            item["sensor_id"] == self.config.sensor_id
            and item["peer_ref"] == peer_ref
            and float(item["expires_at"]) > time.time()
            for item in self.directives
        )

    def observation(
        self,
        peer: str,
        session_key: str,
        transport: Literal["http", "ssh"],
        target: Target,
        signals: list[Signal] | None = None,
        method: Literal["GET", "POST", "HEAD", "OTHER", "SSH"] = "SSH",
        canary: str = "",
    ) -> Observation:
        return Observation(
            event_id=uuid4(),
            sensor_id=self.config.sensor_id,
            session_key=session_key,
            peer_ref=digest(self.config.privacy_key.get_secret_value(), peer, 24),
            transport=transport,
            target=target,
            signals=signals or [],
            method=method,
            canary=canary,
        )

    async def exchange(self, obs: Observation) -> Reply | None:
        try:
            async with asyncio.timeout(self.config.llm_timeout + 3):
                response = await self.client.post(
                    self.config.control_url.rstrip("/") + "/internal/v1/interact",
                    json=obs.model_dump(mode="json"),
                    headers={
                        "Authorization": "Bearer " + self.config.sensor_token.get_secret_value()
                    },
                )
                response.raise_for_status()
                reply = Reply.model_validate_json(response.content)
            await asyncio.to_thread(self.outbox.remove, str(obs.event_id))
            self.last_control = time.monotonic()
            return reply
        except (httpx.HTTPError, TimeoutError, ValueError):
            self.failures += 1
            now = time.monotonic()
            if now - self.last_warning >= 30:
                logger.warning('{"event":"control_unavailable","delivery":"queued"}')
                self.last_warning = now
            return None

    async def deliver(self, obs: Observation) -> Reply:
        # Serialize delivery to preserve session order across outbox replay and live traffic.
        async with self.flush_lock:
            await asyncio.to_thread(self.outbox.put, obs)
            batch = await asyncio.to_thread(self.outbox.batch)
            for pending in batch:
                result = await self.exchange(pending)
                if result is None:
                    return Reply(
                        status=503, body="Service temporarily unavailable.\n", source="fallback"
                    )
                if pending.event_id == obs.event_id:
                    return result
        return Reply(status=503, body="Service temporarily unavailable.\n", source="fallback")

    async def flush(self) -> None:
        delay = 1
        while True:
            try:
                failed = False
                async with self.flush_lock:
                    batch = await asyncio.to_thread(self.outbox.batch)
                    for obs in batch:
                        if await self.exchange(obs) is None:
                            failed = True
                            break
                delay = min(30, delay * 2) if failed else 1
                pending = await asyncio.to_thread(self.outbox.pending)
                response = await self.client.get(
                    self.config.control_url.rstrip("/") + "/internal/v1/directives",
                    headers={
                        "Authorization": "Bearer " + self.config.sensor_token.get_secret_value()
                    },
                )
                response.raise_for_status()
                self.directives = response.json()["items"]
                response = await self.client.post(
                    self.config.control_url.rstrip("/") + "/internal/v1/heartbeat",
                    headers={
                        "Authorization": "Bearer " + self.config.sensor_token.get_secret_value()
                    },
                    json={"sensor_id": self.config.sensor_id, "pending": pending},
                )
                response.raise_for_status()
                self.last_control = time.monotonic()
            except (httpx.HTTPError, sqlite3.Error, ValueError, KeyError):
                logger.warning('{"event":"sensor_health_degraded"}')
                delay = min(30, delay * 2)
            await asyncio.sleep(max(5, delay))


def create_sensor(settings: Settings | None = None) -> FastAPI:
    config = settings or Settings()
    config.require_secrets("sensor")

    @asynccontextmanager
    async def lifespan(app: FastAPI):  # type: ignore[no-untyped-def]
        async with httpx.AsyncClient(
            timeout=config.llm_timeout + 3,
            trust_env=False,
            follow_redirects=False,
            limits=httpx.Limits(max_connections=8),
            verify=config.control_tls(),
        ) as client:
            runtime = SensorRuntime(config, client)
            await asyncio.to_thread(runtime.outbox.initialize)
            app.state.runtime = runtime
            task = asyncio.create_task(runtime.flush())
            try:
                yield
            finally:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)

    @app.api_route(
        "/{path:path}", methods=["GET", "POST", "HEAD", "PUT", "DELETE", "PATCH", "OPTIONS"]
    )
    async def receive(request: Request, path: str) -> Response:
        runtime: SensorRuntime = app.state.runtime
        if path == "_sensor/healthz":
            pending = await asyncio.to_thread(runtime.outbox.pending)
            healthy = pending == 0 and time.monotonic() - runtime.last_control <= 30
            return JSONResponse(
                {"status": "ok" if healthy else "degraded"},
                status_code=200 if healthy else 503,
            )
        if runtime.inflight >= 64:
            return Response(status_code=503)
        peer = request.client.host if request.client else "unknown"
        key = config.privacy_key.get_secret_value()
        peer_ref = digest(key, peer, 24)
        if runtime.blocked(peer_ref):
            runtime.blocked_requests += 1
            return Response("Forbidden\n", status_code=403)
        if not runtime.rate.allow(peer_ref):
            return Response("Too many requests\n", status_code=429, headers={"Retry-After": "60"})
        runtime.inflight += 1
        try:
            body = bytearray()
            async with asyncio.timeout(5):
                async for chunk in request.stream():
                    body.extend(chunk)
                    if len(body) > 16384:
                        return Response("Request too large\n", status_code=413)
            if config.mcp_enabled and path == "mcp":
                return await runtime.mcp.handle(request, bytes(body), peer, peer_ref)
            agent = request.headers.get("user-agent", "")[:256]
            target, signals, canary = http_intent(
                "/" + path,
                request.url.query,
                body.decode("utf-8", errors="replace"),
                agent,
                runtime.persona,
            )
            # A source fingerprint is an association hint, not a person or device identity.
            session_key = digest(key, f"http:{peer}:{agent}:{int(time.time() // 1800)}")
            method: Literal["GET", "POST", "HEAD", "OTHER", "SSH"] = "OTHER"
            if request.method == "GET":
                method = "GET"
            elif request.method == "POST":
                method = "POST"
            elif request.method == "HEAD":
                method = "HEAD"
            obs = runtime.observation(peer, session_key, "http", target, signals, method, canary)
            # Headers and form bodies can contain credentials; retain only their digest.
            summary = f"{request.method} /{path} query keys: " + ",".join(
                list(request.query_params.keys())[:20]
            )
            obs.evidence = capture(
                config.evidence_key.get_secret_value(),
                peer,
                "http",
                summary,
                str(request.url) + "\n" + agent + "\n" + body.decode("utf-8", errors="replace"),
                obs.event_id,
                obs.sensor_id,
            )
            reply = await runtime.deliver(obs)
            return Response(
                content="" if request.method == "HEAD" else reply.body,
                status_code=reply.status,
                media_type=reply.media_type,
                headers={
                    "Server": "nginx",
                    "Cache-Control": "no-store",
                    "X-Content-Type-Options": "nosniff",
                    "Content-Security-Policy": (
                        "default-src 'none'; form-action 'self'; frame-ancestors 'n"
                        "one'; base-uri 'none'"
                    ),
                },
            )
        except TimeoutError:
            return Response("Request timeout\n", status_code=408)
        except (QueueFull, sqlite3.Error):
            logger.error('{"event":"sensor_storage_unavailable"}')
            return Response("Service temporarily unavailable\n", status_code=503)
        finally:
            runtime.inflight -= 1

    return app
