import asyncio
import contextlib
import json
import logging
import os
import signal
import socket
import sqlite3
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4

import asyncssh

from agentharbor.config import Settings
from agentharbor.delivery import QueueFull, RateLimiter
from agentharbor.evidence import TerminalCapture, redact
from agentharbor.persona import Persona
from agentharbor.privacy import digest, http_intent, ssh_intent
from agentharbor.shell import INPUT_BYTES, CommandResult, VirtualShell, VirtualTree, clip
from agentharbor.terminal import TerminalRuntime

logger = logging.getLogger("agentharbor")


def host_keys(config: Settings) -> list[Path]:
    config.state_dir.mkdir(parents=True, exist_ok=True)
    key = config.state_dir / "ssh_host_ed25519_key"
    if not key.exists():
        generated = asyncssh.generate_private_key("ssh-ed25519").export_private_key()
        fd = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(generated)
    keys = [key]
    # Preserve the RSA identity when migrating the existing terminal volume.
    legacy = config.state_dir / "terminal-state/lib/ssh_host_rsa_key"
    if legacy.exists():
        keys.append(legacy)
    return keys


class TerminalProcess(asyncssh.SSHServerProcess[str]):
    def __init__(self, server: "TerminalServer"):
        self.server = server
        super().__init__(server.handle, None, 3, False)

    def connection_lost(self, exc: Exception | None) -> None:
        self.server.channels -= 1
        super().connection_lost(exc)


class TerminalServer(asyncssh.SSHServer):
    def __init__(self, listener: "TerminalListener"):
        self.listener, self.runtime = listener, listener.runtime
        self.persona = listener.persona
        self.tree = VirtualTree(self.persona)
        self.connection: asyncssh.SSHServerConnection | None = None
        self.deadline: asyncio.TimerHandle | None = None
        self.session = uuid4().hex
        self.peer = ""
        self.username = "root"
        self.channels = 0
        self.attempts = 0
        self.started = time.monotonic()

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        self.connection = conn
        self.peer = str(conn.get_extra_info("peername")[0])
        if len(
            self.listener.connections
        ) >= self.runtime.config.ssh_connections or self.runtime.blocked(self.peer):
            self.listener.metrics["rejected"] += 1
            conn.close()
            return
        self.listener.connections.add(conn)
        self.listener.metrics["connections"] = len(self.listener.connections)
        self.deadline = asyncio.get_running_loop().call_later(
            self.runtime.config.ssh_session_seconds, conn.close
        )

    def connection_lost(self, exc: Exception | None) -> None:
        if self.deadline:
            self.deadline.cancel()
        if self.connection:
            self.listener.connections.discard(self.connection)
            self.listener.metrics["connections"] = len(self.listener.connections)

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        self.attempts += 1
        key = digest(self.runtime.config.privacy_key.get_secret_value(), self.peer, 24)
        if self.attempts > 5 or not self.listener.auth_limit.allow(key):
            self.listener.metrics["rejected"] += 1
            if self.connection:
                self.connection.close()
            return False
        accepted = username in {"root", "deploy"} and bool(password)
        if accepted:
            self.username = username
        return accepted

    async def auth_completed(self) -> None:
        try:
            await asyncio.to_thread(
                self.runtime.record, self.session, self.peer, "ssh_login", "SSH login"
            )
        except (QueueFull, sqlite3.Error, ValueError):
            logger.error('{"event":"terminal_login_record_failed"}')
            if self.connection:
                self.connection.close()

    def session_requested(self) -> Any:
        if self.channels >= 4 or self.runtime.blocked(self.peer):
            self.listener.metrics["rejected"] += 1
            return False
        self.channels += 1
        assert self.connection is not None
        return self.connection.create_server_channel(
            window=16384, max_pktsize=4096
        ), TerminalProcess(self)

    async def fetch(self, args: list[str]) -> CommandResult:
        urls = [arg for arg in args[1:] if arg.startswith(("http://", "https://"))]
        if len(urls) != 1 or len([arg for arg in args[1:] if not arg.startswith("-")]) != 1:
            return CommandResult(stderr="curl: invalid URL arguments\n", status=2)
        try:
            url = urlsplit(urls[0])
            valid = (
                url.scheme == "http"
                and not url.username
                and not url.password
                and not url.fragment
                and url.hostname in {"localhost", "127.0.0.1", self.persona.hostname}
                and url.port in {None, 80, 8080}
            )
        except ValueError:
            valid = False
        if not valid:
            return CommandResult(stderr="curl: (7) Failed to connect to host\n", status=7)
        target, signals, canary = http_intent(url.path, url.query, "", "", self.persona)
        observation = self.runtime.observation(
            self.session, self.peer, target, signals, canary, respond=True
        )
        reply = await asyncio.to_thread(self.runtime.deliver, observation)
        return CommandResult(
            stdout=reply.body + ("" if reply.body.endswith("\n") else "\n"),
            status=22 if reply.status >= 400 and "-f" in args else 0,
        )

    async def execute(self, shell: VirtualShell, command: str) -> CommandResult:
        before = time.monotonic()
        cwd = shell.cwd
        target, signals = ssh_intent(clip(command, INPUT_BYTES))
        key = digest(self.runtime.config.privacy_key.get_secret_value(), self.peer, 24)
        if self.runtime.blocked(self.peer):
            result = CommandResult("Connection closed.\n", status=1, close=True)
        elif self.runtime.paused():
            result = CommandResult(
                stderr="Service temporarily unavailable.\n", status=1, close=True
            )
        elif not self.listener.command_limit.allow(key):
            self.listener.metrics["rejected"] += 1
            result = CommandResult(stderr="Command rate limit reached.\n", status=1, close=True)
        else:
            result = await shell.execute(command)
        result.bounded()
        captured = TerminalCapture(
            channel_id=shell.channel_id,
            offset_ms=int((before - self.started) * 1000),
            duration_ms=int((time.monotonic() - before) * 1000),
            cwd=clip(redact(cwd), 256),
            stdin=clip(redact(command), INPUT_BYTES),
            stdout=redact(result.stdout),
            stderr=redact(result.stderr),
            exit_status=result.status,
            output_truncated=result.truncated,
            input_rejected=len(command.encode()) > INPUT_BYTES,
        )
        await asyncio.to_thread(
            self.runtime.record, self.session, self.peer, target, command, signals, captured
        )
        self.listener.metrics["commands"] += 1
        return result

    async def read_command(self, process: asyncssh.SSHServerProcess[str]) -> str | None:
        line: list[str] = []
        length = 0
        async with asyncio.timeout(self.runtime.config.ssh_idle_seconds):
            while True:
                character = await process.stdin.read(1)
                if not character:
                    return "".join(line) if line else None
                if character == "\n":
                    return "".join(line).rstrip("\r")
                line.append(character)
                length += len(character.encode())
                if length > INPUT_BYTES:
                    raise ValueError("Terminal input limit")

    async def handle(self, process: asyncssh.SSHServerProcess[str]) -> None:
        shell = VirtualShell(self.persona, self.tree, self.username, self.fetch)
        try:
            if process.subsystem:
                process.exit(127)
                return
            if process.command is not None:
                result = await self.execute(shell, process.command)
                process.stdout.write(result.stdout)
                process.stderr.write(result.stderr)
                await process.stdout.drain()
                process.exit(result.status)
                if result.close and self.connection:
                    self.connection.close()
                return
            if process.term_type:
                process.stdout.write(self.persona.files()["/etc/motd"].decode())
            for _ in range(1000):
                if process.term_type:
                    process.stdout.write(shell.prompt())
                try:
                    command = await self.read_command(process)
                except (asyncssh.SignalReceived, asyncssh.BreakReceived):
                    process.stdout.write("\n")
                    continue
                if command is None:
                    process.exit(shell.status)
                    return
                result = await self.execute(shell, command)
                process.stdout.write(result.stdout)
                process.stderr.write(result.stderr)
                await process.stdout.drain()
                if result.close:
                    process.exit(result.status)
                    return
            self.listener.metrics["rejected"] += 1
            process.exit(1)
        except (TimeoutError, ValueError, QueueFull, sqlite3.Error, asyncssh.Error, OSError):
            self.listener.metrics["errors"] += 1
            logger.warning('{"event":"terminal_session_stopped"}')
            process.exit(1)


class TerminalListener:
    def __init__(self, runtime: TerminalRuntime):
        self.runtime, self.persona = runtime, Persona.from_settings(runtime.config)
        self.connections: set[asyncssh.SSHServerConnection] = set()
        self.auth_limit = RateLimiter(runtime.config.requests_per_minute)
        self.command_limit = RateLimiter(runtime.config.requests_per_minute)
        self.metrics = runtime.ssh_metrics

    async def listen(
        self, host: str = "127.0.0.1", port: int | None = None
    ) -> asyncssh.SSHAcceptor:
        return await asyncssh.create_server(
            lambda: TerminalServer(self),
            host,
            port if port is not None else self.runtime.config.ssh_port,
            server_host_keys=host_keys(self.runtime.config),
            server_version="OpenSSH_9.2p1 Debian-2+deb12u3",
            encoding="utf-8",
            errors="strict",
            config=None,
            password_auth=True,
            public_key_auth=False,
            kbdint_auth=False,
            host_based_auth=False,
            gss_auth=False,
            gss_kex=False,
            agent_forwarding=False,
            x11_forwarding=False,
            allow_scp=False,
            login_timeout=20,
            line_editor=True,
            max_line_length=INPUT_BYTES + 1,
            line_history=20,
            window=16384,
            max_pktsize=4096,
        )

    async def close(self) -> None:
        connections = list(self.connections)
        for connection in connections:
            connection.close()
        await asyncio.gather(*(connection.wait_closed() for connection in connections))
        logger.info(
            json.dumps(
                {
                    "event": "terminal_stopped",
                    "commands": self.metrics["commands"],
                    "rejected": self.metrics["rejected"],
                    "errors": self.metrics["errors"],
                }
            )
        )


async def run(config: Settings) -> None:
    runtime = TerminalRuntime(config)
    listener = TerminalListener(runtime)
    stopped = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, stopped.set)
    runtime.start()
    try:
        acceptor = await listener.listen("0.0.0.0")  # noqa: S104 - Container port binding is explicit.
        logger.info('{"event":"terminal_started","kernel":"independent-v1"}')
        try:
            await stopped.wait()
        finally:
            acceptor.close()
            await acceptor.wait_closed()
            await listener.close()
    finally:
        await asyncio.to_thread(runtime.close)


def serve(config: Settings) -> None:
    try:
        asyncio.run(run(config))
    except KeyboardInterrupt:
        logger.info('{"event":"terminal_interrupted"}')


def health(config: Settings) -> bool:
    try:
        data = json.loads((config.state_dir / "terminal-health.json").read_text())
        if time.time() - data["updated"] > 30 or data["pending"]:
            return False
        with socket.create_connection(("127.0.0.1", config.ssh_port), timeout=2) as connection:
            return connection.recv(256).startswith(b"SSH-2.0-")
    except (OSError, ValueError, KeyError):
        return False
