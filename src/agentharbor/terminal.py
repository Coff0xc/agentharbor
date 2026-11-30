import json
import logging
import sqlite3
import threading
import time
from typing import Any
from uuid import uuid4

import httpx

from agentharbor.config import Settings
from agentharbor.delivery import Outbox, QueueFull
from agentharbor.evidence import TerminalCapture, capture
from agentharbor.models import Observation, Reply, Signal, Target
from agentharbor.privacy import digest

logger = logging.getLogger("agentharbor")


class TerminalRuntime:
    def __init__(self, config: Settings, client: httpx.Client | None = None):
        config.require_secrets("sensor")
        self.config = config
        self.outbox = Outbox(config.state_dir / "terminal-outbox.db", config.spool_limit)
        self.outbox.initialize()
        self.client = client or httpx.Client(
            base_url=config.control_url.rstrip("/"),
            timeout=config.llm_timeout + 3,
            trust_env=False,
            verify=config.control_tls(),
            follow_redirects=False,
            headers={"Authorization": "Bearer " + config.sensor_token.get_secret_value()},
        )
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.worker: threading.Thread | None = None
        self.policy_seen = 0.0
        self.policy_mode = "paused"
        self.failures = 0
        self.last_warning = -60.0
        self.directives: list[dict[str, Any]] = []
        self.ssh_metrics = {"connections": 0, "commands": 0, "rejected": 0, "errors": 0}

    def blocked(self, peer: str) -> bool:
        peer_ref = digest(self.config.privacy_key.get_secret_value(), peer, 24)
        return any(
            item["sensor_id"] == self.config.sensor_id
            and item["peer_ref"] == peer_ref
            and item["expires_at"] > time.time()
            for item in self.directives
        )

    def observation(
        self,
        session: str,
        peer: str,
        target: Target,
        signals: list[Signal] | None = None,
        canary: str = "",
        respond: bool = False,
    ) -> Observation:
        key = self.config.privacy_key.get_secret_value()
        return Observation(
            event_id=uuid4(),
            sensor_id=self.config.sensor_id,
            session_key=digest(key, "terminal:" + session),
            peer_ref=digest(key, peer, 24),
            transport="ssh",
            target=target,
            method="SSH",
            signals=signals or [],
            canary=canary,
            respond=respond,
        )

    def record(
        self,
        session: str,
        peer: str,
        target: Target,
        raw: str,
        signals: list[Signal] | None = None,
        terminal: TerminalCapture | None = None,
    ) -> Reply:
        obs = self.observation(session, peer, target, signals)
        obs.evidence = capture(
            self.config.evidence_key.get_secret_value(),
            peer,
            "ssh",
            raw,
            raw,
            obs.event_id,
            obs.sensor_id,
            terminal=terminal if self.config.ssh_recording else None,
        )
        return self.deliver(obs)

    def exchange(self, obs: Observation) -> Reply | None:
        try:
            response = self.client.post("/internal/v1/interact", json=obs.model_dump(mode="json"))
            response.raise_for_status()
            reply = Reply.model_validate_json(response.content)
            self.outbox.remove(str(obs.event_id))
            return reply
        except (httpx.HTTPError, ValueError):
            self.failures += 1
            if time.monotonic() - self.last_warning >= 30:
                logger.warning('{"event":"terminal_delivery_queued"}')
                self.last_warning = time.monotonic()
            return None

    def deliver(self, obs: Observation) -> Reply:
        with self.lock:
            try:
                self.outbox.put(obs)
            except (QueueFull, sqlite3.Error):
                logger.error('{"event":"terminal_queue_unavailable"}')
                self.policy_seen = 0.0
                raise
            for item in self.outbox.batch():
                reply = self.exchange(item)
                if reply is None:
                    break
                if item.event_id == obs.event_id:
                    return reply
        return Reply(
            status=503, body="Diagnostic service temporarily unavailable.\n", source="fallback"
        )

    def synchronize(self) -> None:
        with self.lock:
            for obs in self.outbox.batch():
                if self.exchange(obs) is None:
                    break
            response = self.client.get("/internal/v1/policy")
            response.raise_for_status()
            policy = response.json()
            mode = policy["mode"]
            if mode not in {"observe", "adaptive", "paused"}:
                raise ValueError("Invalid policy response")
            self.policy_mode = mode
            self.policy_seen = time.monotonic()
            response = self.client.get("/internal/v1/directives")
            response.raise_for_status()
            self.directives = response.json()["items"]
            response = self.client.post(
                "/internal/v1/heartbeat",
                json={
                    "sensor_id": self.config.sensor_id,
                    "pending": self.outbox.pending(),
                    **({"terminal": self.ssh_metrics.copy()} if self.config.node_id else {}),
                },
            )
            response.raise_for_status()
            status_file = self.config.state_dir / "terminal-health.json"
            staging = status_file.with_suffix(".tmp")
            staging.write_text(
                json.dumps(
                    {
                        "updated": time.time(),
                        "pending": self.outbox.pending(),
                        "delivery_failures": self.failures,
                        "terminal": self.ssh_metrics.copy(),
                    }
                ),
                encoding="utf-8",
            )
            staging.replace(status_file)

    def paused(self) -> bool:
        return self.policy_mode == "paused" or time.monotonic() - self.policy_seen > 30

    def start(self) -> None:
        def work() -> None:
            while not self.stop_event.is_set():
                try:
                    self.synchronize()
                except (httpx.HTTPError, sqlite3.Error, ValueError, KeyError, OSError):
                    logger.warning('{"event":"terminal_heartbeat_degraded"}')
                self.stop_event.wait(5)

        self.worker = threading.Thread(target=work, name="terminal-delivery", daemon=True)
        self.worker.start()

    def close(self) -> None:
        self.stop_event.set()
        if self.worker:
            self.worker.join(timeout=self.config.llm_timeout + 5)
        self.client.close()
